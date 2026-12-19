use std::time::Instant;

use bytes::Bytes;
use quinn::{RecvStream, SendStream, VarInt};
use zeroize::Zeroizing;

use super::{Member, State, MAX_MEMBERS};

pub(super) const VERSION: u8 = 1;
pub(super) const ROOM_CLOSED: VarInt = VarInt::from_u32(1);
pub(super) const LEFT: VarInt = VarInt::from_u32(2);
pub(super) const PROTOCOL_ERROR: VarInt = VarInt::from_u32(3);
pub(super) const MAX_AUDIO: usize = 1024;
const MAX_CONTROL: usize = 1200;
const VOICE_TYPE: u8 = 1;
const VOICE_HEADER: usize = 19;

const JOIN: u8 = 1;
const JOIN_ACCEPTED: u8 = 2;
const JOIN_REJECTED: u8 = 3;
const LEAVE: u8 = 4;
const ROOM_STATE: u8 = 5;
const USER_STATE: u8 = 6;
const ROOM_CLOSED_MESSAGE: u8 = 7;
const CHAT_SEND: u8 = 8;
const CHAT_DELIVERY: u8 = 9;
const CHAT_HISTORY_START: u8 = 10;
pub(crate) const CHAT_LIMIT: usize = 256;

#[derive(Copy, Clone)]
pub(super) enum Reject {
    Access = 1,
    Full = 2,
    Version = 3,
    Invalid = 4,
    Unavailable = 5,
}

impl Reject {
    pub(super) fn message(self) -> &'static str {
        match self {
            Self::Access => "Доступ к комнате отклонён",
            Self::Full => "Достигнут лимит участников",
            Self::Version => "Несовместимая версия приложения",
            Self::Invalid => "Некорректный запрос подключения",
            Self::Unavailable => "Комната временно недоступна",
        }
    }
}

pub(super) enum Control {
    Join {
        room: [u8; 16],
        secret: Zeroizing<[u8; 32]>,
        name: String,
        state: State,
    },
    Accepted(u64),
    Rejected(Reject),
    Leave,
    Members(Vec<Member>),
    UserState(State),
    ChatSend(String),
    ChatDelivery(super::ChatLine),
    ChatHistoryStart(u8),
    RoomClosed,
}

#[derive(Debug)]
pub(super) enum FrameError {
    Io,
    Invalid,
    Version,
}

impl FrameError {
    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::Io => "Соединение прервано",
            Self::Invalid => "Ошибка сетевого протокола",
            Self::Version => Reject::Version.message(),
        }
    }
}

// Every reliable frame starts with its two-byte big-endian length (excluding the
// length itself), then the protocol version, message kind and message payload.
pub(super) async fn read(stream: &mut RecvStream) -> Result<Control, FrameError> {
    let mut length = [0; 2];
    stream
        .read_exact(&mut length)
        .await
        .map_err(|_| FrameError::Io)?;
    let length = usize::from(u16::from_be_bytes(length));
    if !(2..=MAX_CONTROL).contains(&length) {
        return Err(FrameError::Invalid);
    }
    let mut bytes = Zeroizing::new(vec![0; length]);
    stream
        .read_exact(bytes.as_mut_slice())
        .await
        .map_err(|_| FrameError::Io)?;
    decode(&bytes)
}

fn decode(bytes: &[u8]) -> Result<Control, FrameError> {
    let [version, kind, rest @ ..] = bytes else {
        return Err(FrameError::Invalid);
    };
    if *version != VERSION {
        return Err(FrameError::Version);
    }
    Ok(match (*kind, rest) {
        (JOIN, rest) if rest.len() >= 48 => {
            let [flags, len, name @ ..] = &rest[48..] else {
                return Err(FrameError::Invalid);
            };
            Control::Join {
                room: rest[..16].try_into().map_err(|_| FrameError::Invalid)?,
                secret: Zeroizing::new(rest[16..48].try_into().map_err(|_| FrameError::Invalid)?),
                name: parse_name(*len, name)?.to_owned(),
                state: decode_state(*flags)?,
            }
        }
        (JOIN_ACCEPTED, id) if id.len() == 8 => Control::Accepted(parse_id(id)?),
        (JOIN_REJECTED, [reason]) => Control::Rejected(match reason {
            1 => Reject::Access,
            2 => Reject::Full,
            3 => Reject::Version,
            4 => Reject::Invalid,
            5 => Reject::Unavailable,
            _ => return Err(FrameError::Invalid),
        }),
        (LEAVE, []) => Control::Leave,
        (ROOM_STATE, [count, rest @ ..]) => Control::Members(decode_members(*count, rest)?),
        (USER_STATE, [flags]) => Control::UserState(decode_state(*flags)?),
        (CHAT_HISTORY_START, [count]) if usize::from(*count) <= super::CHAT_HISTORY => {
            Control::ChatHistoryStart(*count)
        }
        (CHAT_SEND, text) => Control::ChatSend(parse_chat(text)?),
        (CHAT_DELIVERY, payload) if payload.len() >= 9 => {
            let (name, text) = payload[9..]
                .split_at_checked(payload[8] as usize)
                .ok_or(FrameError::Invalid)?;
            Control::ChatDelivery(super::ChatLine {
                id: parse_id(&payload[..8])?,
                name: parse_name(payload[8], name)?.to_owned(),
                text: parse_chat(text)?,
            })
        }
        (ROOM_CLOSED_MESSAGE, []) => Control::RoomClosed,
        _ => return Err(FrameError::Invalid),
    })
}

fn decode_members(count: u8, mut rest: &[u8]) -> Result<Vec<Member>, FrameError> {
    let count = usize::from(count);
    if !(1..=MAX_MEMBERS).contains(&count) {
        return Err(FrameError::Invalid);
    }
    let mut members: Vec<Member> = Vec::with_capacity(count);
    for _ in 0..count {
        if rest.len() < 10 {
            return Err(FrameError::Invalid);
        }
        let id = parse_id(&rest[..8])?;
        let state = decode_state(rest[8])?;
        let name_len = rest[9];
        let (name, remainder) = rest[10..]
            .split_at_checked(usize::from(name_len))
            .ok_or(FrameError::Invalid)?;
        if members.iter().any(|member| member.id == id) {
            return Err(FrameError::Invalid);
        }
        members.push(Member {
            id,
            name: parse_name(name_len, name)?.to_owned(),
            muted: state.muted,
            deaf: state.deaf,
        });
        rest = remainder;
    }
    if !rest.is_empty() {
        return Err(FrameError::Invalid);
    }
    Ok(members)
}

fn parse_id(id: &[u8]) -> Result<u64, FrameError> {
    let id = u64::from_be_bytes(id.try_into().map_err(|_| FrameError::Invalid)?);
    (id != 0).then_some(id).ok_or(FrameError::Invalid)
}

fn parse_chat(bytes: &[u8]) -> Result<String, FrameError> {
    let text = std::str::from_utf8(bytes).map_err(|_| FrameError::Invalid)?;
    valid_chat(text)
        .then(|| text.to_owned())
        .ok_or(FrameError::Invalid)
}

pub(crate) fn valid_chat(text: &str) -> bool {
    valid_line(text, CHAT_LIMIT)
}

pub(crate) fn valid_name(name: &str) -> bool {
    valid_line(name, 32)
}

fn valid_line(name: &str, limit: usize) -> bool {
    !name.trim().is_empty()
        && name.chars().count() <= limit
        && !name.chars().any(|c| {
            c.is_control()
                || matches!(c, '\u{061c}' | '\u{200b}' | '\u{200e}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
}

fn parse_name(length: u8, bytes: &[u8]) -> Result<&str, FrameError> {
    if bytes.len() != usize::from(length) {
        return Err(FrameError::Invalid);
    }
    let name = std::str::from_utf8(bytes).map_err(|_| FrameError::Invalid)?;
    valid_name(name).then_some(name).ok_or(FrameError::Invalid)
}

fn encode_state(state: State) -> u8 {
    u8::from(state.muted) | (u8::from(state.deaf) << 1)
}

fn decode_state(flags: u8) -> Result<State, FrameError> {
    if flags > 3 {
        return Err(FrameError::Invalid);
    }
    Ok(State {
        muted: flags & 1 != 0,
        deaf: flags & 2 != 0,
    })
}

pub(super) async fn write(stream: &mut SendStream, control: &Control) -> Result<(), FrameError> {
    let mut frame = Zeroizing::new(Vec::with_capacity(match control {
        Control::Join { name, .. } => 54 + name.len(),
        Control::Members(members) => {
            5 + members
                .iter()
                .map(|member| 10 + member.name.len())
                .sum::<usize>()
        }
        Control::ChatDelivery(line) => 13 + line.name.len() + line.text.len(),
        Control::ChatSend(text) => 4 + text.len(),
        _ => 12,
    }));
    frame.extend_from_slice(&[0, 0, VERSION]);
    match control {
        Control::Join {
            room,
            secret,
            name,
            state,
        } => {
            frame.push(JOIN);
            frame.extend_from_slice(room);
            frame.extend_from_slice(secret.as_ref());
            frame.push(encode_state(*state));
            frame.push(name.len() as u8);
            frame.extend_from_slice(name.as_bytes());
        }
        Control::Accepted(id) => {
            frame.push(JOIN_ACCEPTED);
            frame.extend_from_slice(&id.to_be_bytes());
        }
        Control::Rejected(reason) => frame.extend_from_slice(&[JOIN_REJECTED, *reason as u8]),
        Control::Leave => frame.push(LEAVE),
        Control::Members(members) => {
            frame.extend_from_slice(&[ROOM_STATE, members.len() as u8]);
            for member in members {
                frame.extend_from_slice(&member.id.to_be_bytes());
                frame.push(encode_state(State {
                    muted: member.muted,
                    deaf: member.deaf,
                }));
                frame.push(member.name.len() as u8);
                frame.extend_from_slice(member.name.as_bytes());
            }
        }
        Control::UserState(state) => frame.extend_from_slice(&[USER_STATE, encode_state(*state)]),
        Control::ChatHistoryStart(count) => {
            if usize::from(*count) > super::CHAT_HISTORY {
                return Err(FrameError::Invalid);
            }
            frame.extend_from_slice(&[CHAT_HISTORY_START, *count]);
        }
        Control::ChatSend(text) => {
            if !valid_chat(text) {
                return Err(FrameError::Invalid);
            }
            frame.push(CHAT_SEND);
            frame.extend_from_slice(text.as_bytes());
        }
        Control::ChatDelivery(line) => {
            if !valid_name(&line.name) || !valid_chat(&line.text) || line.id == 0 {
                return Err(FrameError::Invalid);
            }
            frame.push(CHAT_DELIVERY);
            frame.extend_from_slice(&line.id.to_be_bytes());
            frame.push(line.name.len() as u8);
            frame.extend_from_slice(line.name.as_bytes());
            frame.extend_from_slice(line.text.as_bytes());
        }
        Control::RoomClosed => frame.push(ROOM_CLOSED_MESSAGE),
    }
    let length = frame.len() - 2;
    if length > MAX_CONTROL {
        return Err(FrameError::Invalid);
    }
    frame[..2].copy_from_slice(&(length as u16).to_be_bytes());
    stream.write_all(&frame).await.map_err(|_| FrameError::Io)
}

pub(super) struct Voice<'a> {
    pub(super) id: u64,
    pub(super) seq: u32,
    pub(super) audio: &'a [u8],
}

// The voice header is version, kind, sender, sequence, monotonic milliseconds,
// and reserved flags. Multibyte fields are big-endian.
pub(super) fn encode_voice(id: u64, seq: u32, timestamp: u32, audio: &[u8]) -> Bytes {
    let mut bytes = Vec::with_capacity(VOICE_HEADER + audio.len());
    bytes.extend_from_slice(&[VERSION, VOICE_TYPE]);
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(&seq.to_be_bytes());
    bytes.extend_from_slice(&timestamp.to_be_bytes());
    bytes.push(0);
    bytes.extend_from_slice(audio);
    Bytes::from(bytes)
}

pub(super) fn decode_voice(bytes: &[u8]) -> Option<Voice<'_>> {
    if !(VOICE_HEADER + 1..=VOICE_HEADER + MAX_AUDIO).contains(&bytes.len())
        || bytes[..2] != [VERSION, VOICE_TYPE]
        || bytes[18] != 0
    {
        return None;
    }
    Some(Voice {
        id: parse_id(&bytes[2..10]).ok()?,
        seq: u32::from_be_bytes(bytes[10..14].try_into().ok()?),
        audio: &bytes[VOICE_HEADER..],
    })
}

#[derive(Default)]
pub(super) struct SequenceWindow {
    highest: u32,
    received: u64,
}

impl SequenceWindow {
    pub(super) fn accept(&mut self, seq: u32) -> bool {
        if self.received == 0 {
            self.highest = seq;
            self.received = 1;
            return true;
        }
        let ahead = seq.wrapping_sub(self.highest);
        if ahead != 0 && ahead < (1 << 31) {
            self.highest = seq;
            self.received = self.received.checked_shl(ahead).unwrap_or(0) | 1;
            return true;
        }
        let behind = self.highest.wrapping_sub(seq);
        let Some(mask) = 1_u64.checked_shl(behind) else {
            return false;
        };
        if self.received & mask != 0 {
            return false;
        }
        self.received |= mask;
        true
    }
}

pub(super) struct Rate {
    tokens: f64,
    burst: f64,
    per_second: f64,
    updated: Instant,
}

impl Rate {
    pub(super) fn new(burst: f64, per_second: f64) -> Self {
        Self {
            tokens: burst,
            burst,
            per_second,
            updated: Instant::now(),
        }
    }

    pub(super) fn allow(&mut self) -> bool {
        let now = Instant::now();
        self.tokens =
            (self.tokens + (now - self.updated).as_secs_f64() * self.per_second).min(self.burst);
        self.updated = now;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_window_handles_wrap_reordering_and_duplicates() {
        let mut window = SequenceWindow::default();
        assert!(window.accept(u32::MAX - 1));
        assert!(window.accept(1));
        assert!(window.accept(u32::MAX));
        assert!(window.accept(0));
        assert!(!window.accept(u32::MAX));
        assert!(!window.accept(1));
        assert!(window.accept(100));
        assert!(!window.accept(1));
    }

    #[test]
    fn malformed_voice_and_control_are_rejected() {
        let voice = encode_voice(1, 2, 3, &[4]);
        assert!(decode_voice(&voice[..VOICE_HEADER]).is_none());
        assert!(decode_voice(&[0; VOICE_HEADER + MAX_AUDIO + 1]).is_none());
        assert_eq!(decode_voice(&voice).unwrap().audio, &[4]);
        assert!(matches!(
            decode(&[VERSION, JOIN, 0]),
            Err(FrameError::Invalid)
        ));
        assert!(matches!(decode(&[2, LEAVE]), Err(FrameError::Version)));
        assert!(matches!(
            decode(&[VERSION, ROOM_STATE, 9]),
            Err(FrameError::Invalid)
        ));
        assert!(matches!(
            decode(&[VERSION, USER_STATE, 4]),
            Err(FrameError::Invalid)
        ));
    }
}
