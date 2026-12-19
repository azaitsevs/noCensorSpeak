use super::codec::{PcmFrame, RATE};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Cue {
    Join,
    Leave,
    MicOn,
    MicOff,
    AudioOn,
    AudioOff,
    Message,
}

impl Cue {
    pub(super) fn pcm(self) -> &'static [u8] {
        match self {
            Self::Join => include_bytes!("../../assets/cues/join.pcm"),
            Self::Leave => include_bytes!("../../assets/cues/leave.pcm"),
            Self::MicOn => include_bytes!("../../assets/cues/mic-on.pcm"),
            Self::MicOff => include_bytes!("../../assets/cues/mic-off.pcm"),
            Self::AudioOn => include_bytes!("../../assets/cues/audio-on.pcm"),
            Self::AudioOff => include_bytes!("../../assets/cues/audio-off.pcm"),
            Self::Message => include_bytes!("../../assets/cues/message.pcm"),
        }
    }

    pub(super) fn samples(self) -> impl Iterator<Item = f32> {
        self.pcm()
            .chunks_exact(2)
            .map(|p| i16::from_le_bytes([p[0], p[1]]) as f32 / 32768.)
    }
}

// One short notification at a time. Do not feed any of it to the capture path.
#[derive(Default)]
pub(super) struct Player {
    bytes: &'static [u8],
    next: Option<Cue>,
    last_chat: Option<Instant>,
}

impl Player {
    pub(super) fn start(&mut self, cue: Cue, now: Instant) {
        if cue == Cue::Message {
            if self
                .last_chat
                .is_some_and(|t| now.duration_since(t) < Duration::from_millis(650))
            {
                return;
            }
            self.last_chat = Some(now);
        }
        if self.bytes.is_empty() {
            self.bytes = cue.pcm();
        } else {
            self.next = Some(cue);
        }
    }

    pub(super) fn active(&self) -> bool {
        !self.bytes.is_empty()
    }

    pub(super) fn blend(&mut self, output: &mut PcmFrame) {
        let n = self.bytes.len().min(output.len() * 2);
        for (sample, pair) in output.iter_mut().zip(self.bytes[..n].chunks_exact(2)) {
            *sample += i16::from_le_bytes([pair[0], pair[1]]) as f32 / 32768.;
        }
        self.bytes = &self.bytes[n..];
        if self.bytes.is_empty() {
            if let Some(cue) = self.next.take() {
                self.bytes = cue.pcm();
            }
        }
    }
}

const _: () = assert!(RATE == 48_000);

#[cfg(test)]
mod tests {
    use super::super::codec::FRAME;
    use super::*;
    #[test]
    fn embedded_cues_are_short_distinct_and_never_queued_indefinitely() {
        let mut sounds = std::collections::HashSet::new();
        let now = Instant::now();
        for cue in [
            Cue::Join,
            Cue::Leave,
            Cue::MicOn,
            Cue::MicOff,
            Cue::AudioOn,
            Cue::AudioOff,
            Cue::Message,
        ] {
            assert!(sounds.insert(cue.pcm()));
            assert_eq!(cue.pcm().len() % 2, 0);
            let peak = cue.samples().map(f32::abs).fold(0., f32::max);
            assert!((0.05..0.25).contains(&peak));
            let mut playback = Player::default();
            playback.start(cue, now);
            let mut count = 0;
            while playback.active() {
                playback.blend(&mut [0.; FRAME]);
                count += 1;
                assert!(count <= 20);
            }
            assert!(count > 2);
        }
        let mut playback = Player::default();
        for _ in 0..100 {
            playback.start(Cue::Message, now);
        }
        assert!(playback.next.is_none());
    }
}
