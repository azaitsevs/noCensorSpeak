use crate::{
    audio::{self, Audio, AudioSettings, VoiceMode},
    network::{self, Network},
};
use eframe::egui;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        mpsc::{self, Receiver, Sender},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

pub enum Start {
    Host {
        name: String,
        port: u16,
        external: Option<std::net::SocketAddr>,
        auto_network: bool,
    },
    Join {
        name: String,
        key: String,
    },
    Monitor,
}

pub enum Command {
    Chat(String),
    Typing(bool),
    ShareGame(Option<u16>),
    Settings(AudioSettings),
    State {
        muted: bool,
        deaf: bool,
    },
    #[cfg(not(windows))]
    Ptt(bool),
    Monitor(bool),
    Gain(u64, f32),
    Stop,
}

pub enum Update {
    Room(network::Event),
    Speaking(u64),
    Level(f32),
    Warning(String),
    AudioDevice {
        input: bool,
        warning: Option<String>,
    },
}

pub struct Session {
    events: Arc<Mutex<VecDeque<Update>>>,
    tx: Sender<Command>,
    typing: bool,
    worker: Option<thread::JoinHandle<()>>,
}

impl Session {
    pub fn start(
        start: Start,
        settings: AudioSettings,
        ctx: egui::Context,
    ) -> Result<Self, String> {
        let (tx, commands) = mpsc::channel();
        let events = Arc::new(Mutex::new(VecDeque::new()));
        let updates = Arc::clone(&events);
        let worker = thread::Builder::new()
            .name("voice-session".into())
            .spawn(move || {
                let emit = |event| {
                    let mut pending = updates.lock().unwrap();
                    let wake = pending.is_empty();
                    // Chat is ordered. Do not coalesce it with other lines while minimized.
                    if matches!(event, Update::Room(network::Event::Chat(_))) {
                        let is_chat =
                            |item: &Update| matches!(item, Update::Room(network::Event::Chat(_)));
                        if pending.iter().filter(|item| is_chat(item)).count()
                            >= network::CHAT_HISTORY
                        {
                            if let Some(oldest) = pending.iter().position(is_chat) {
                                pending.remove(oldest);
                            }
                        }
                    }
                    // A minimized window needs the latest levels, roster and status only.
                    pending.retain(|prior| match (prior, &event) {
                        (Update::Speaking(a), Update::Speaking(b)) => a != b,
                        (Update::Speaking(id), Update::Room(network::Event::Members(m))) => {
                            m.iter().any(|p| p.id == *id)
                        }
                        (
                            Update::Room(network::Event::Chat(_)),
                            Update::Room(network::Event::Chat(_)),
                        ) => true,
                        (Update::Room(a), Update::Room(b)) => {
                            std::mem::discriminant(a) != std::mem::discriminant(b)
                        }
                        (
                            Update::AudioDevice { input: a, .. },
                            Update::AudioDevice { input: b, .. },
                        ) => a != b,
                        (a, b) => std::mem::discriminant(a) != std::mem::discriminant(b),
                    });
                    pending.push_back(event);
                    drop(pending);
                    if wake {
                        ctx.request_repaint();
                    }
                };
                let result = match start {
                    Start::Host {
                        name,
                        port,
                        external: None,
                        auto_network: true,
                    } => Network::host_auto(name, port).map(Some),
                    Start::Host {
                        name,
                        port,
                        external: None,
                        auto_network: false,
                    } => Network::host_without_mapping(name, port).map(Some),
                    Start::Host {
                        name,
                        port,
                        external,
                        ..
                    } => Network::host(name, port, external).map(Some),
                    Start::Join { name, key } => Network::join(name, key).map(Some),
                    Start::Monitor => Ok(None),
                };
                let net = match result {
                    Ok(net) => net,
                    Err(e) => {
                        emit(Update::Room(network::Event::Closed(e)));
                        return;
                    }
                };
                run(net, settings, commands, emit, audio::notify_room_closed);
            })
            .map_err(|_| "Не удалось запустить голосовую сессию".to_owned())?;
        Ok(Self {
            events,
            tx,
            typing: false,
            worker: Some(worker),
        })
    }

    pub fn set_typing(&mut self, typing: bool) {
        if self.typing != typing {
            self.typing = typing;
            self.send(Command::Typing(typing));
        }
    }

    pub fn send(&self, command: Command) {
        let _ = self.tx.send(command);
    }
    pub fn take_updates(&self) -> VecDeque<Update> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.tx.send(Command::Stop);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

// Windows exposes key state while another application has the foreground.
#[cfg(windows)]
fn ptt_held(key: &str, _focused: bool) -> bool {
    #[link(name = "user32")]
    extern "system" {
        fn GetAsyncKeyState(vkey: i32) -> i16;
    }
    let vk = match key.as_bytes() {
        [c @ b'A'..=b'Z'] => i32::from(*c),
        b"Space" => 0x20,
        _ => return false,
    };
    unsafe { GetAsyncKeyState(vk) < 0 }
}

#[cfg(not(windows))]
fn ptt_held(_: &str, focused: bool) -> bool {
    focused
}

fn run(
    mut net: Option<Network>,
    mut settings: AudioSettings,
    commands: Receiver<Command>,
    emit: impl Fn(Update),
    notify_room_closed: impl FnOnce(&AudioSettings, bool),
) {
    let mut mic_check = net.is_none();
    let mut typing = false;
    let mut ready = false;
    let mut audio = None;
    let mut muted = false;
    let mut deaf = false;
    #[cfg(not(windows))]
    let mut focused_ptt = false;
    #[cfg(windows)]
    let focused_ptt = false;
    let mut own_id = 0;
    let mut speakers = HashMap::<u64, Instant>::new();
    let mut members = HashSet::<u64>::new();
    let mut last_state = None;
    let mut wanted_audio = true;
    let mut audio_revision = 0;
    let mut audio_warnings = audio::DeviceWarnings::default();
    let mut level_at = Instant::now();
    let mut last_level = -1.0_f32;
    loop {
        if (ready || mic_check) && audio.is_none() && wanted_audio {
            wanted_audio = false;
            match Audio::start(settings.clone()) {
                Ok(a) => {
                    a.set_state(muted, deaf, false);
                    a.set_mic_check(mic_check);
                    a.set_active(ready);
                    audio = Some(a);
                    last_state = None;
                }
                Err(e) => emit(Update::Warning(e)),
            }
        }
        match commands.recv_timeout(Duration::from_millis(5)) {
            Ok(first) => {
                for cmd in std::iter::once(first).chain(commands.try_iter()) {
                    match cmd {
                        Command::Stop => return,
                        Command::Typing(active) => typing = active,
                        Command::Chat(text) => {
                            if !ready || !net.as_mut().is_some_and(|net| net.send_chat(text)) {
                                emit(Update::Warning(
                                    "Сообщение не отправлено. Повторите позже.".into(),
                                ));
                            }
                        }
                        Command::ShareGame(port) => {
                            if let Some(n) = &net {
                                n.share_game(port);
                            }
                        }
                        Command::Settings(s) => {
                            settings = s;
                            if let Some(a) = &audio {
                                a.update(settings.clone());
                            }
                            wanted_audio = true;
                        }
                        Command::State { muted: m, deaf: d } => {
                            muted = m;
                            deaf = d;
                            if let Some(n) = &net {
                                n.set_state(muted || mic_check, deaf);
                            }
                        }
                        #[cfg(not(windows))]
                        Command::Ptt(held) => focused_ptt = held,
                        Command::Monitor(on) => {
                            mic_check = on;
                            if let Some(a) = &audio {
                                a.set_mic_check(on);
                            }
                            if let Some(n) = &net {
                                n.set_state(muted || on, deaf);
                            }
                        }
                        Command::Gain(id, g) => {
                            if let Some(a) = &audio {
                                a.set_peer_gain(id, g);
                            }
                        }
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        let held = matches!(settings.mode, VoiceMode::PushToTalk)
            && !typing
            && ptt_held(&settings.push_to_talk_key, focused_ptt);
        let state = (muted, deaf, held);
        if last_state != Some(state) {
            if let Some(a) = &audio {
                a.set_state(muted, deaf, held);
            }
            last_state = Some(state);
        }
        let mut spoke = |id| {
            let now = Instant::now();
            if speakers
                .get(&id)
                .is_none_or(|last| now.duration_since(*last) >= Duration::from_millis(150))
            {
                speakers.insert(id, now);
                emit(Update::Speaking(id));
            }
        };
        if let Some(n) = &net {
            for _ in 0..256 {
                let event = match n.events.try_recv() {
                    Ok(event) => event,
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        emit(Update::Room(network::Event::Closed(
                            "Соединение завершено".into(),
                        )));
                        return;
                    }
                };
                match event {
                    network::Event::Voice { id, seq, data } => {
                        if ready && members.contains(&id) {
                            if let Some(a) = &audio {
                                if !deaf {
                                    a.play(id, seq, data);
                                }
                            }
                            spoke(id);
                        }
                    }
                    network::Event::Ready { own_id: id, invite } => {
                        ready = true;
                        own_id = id;
                        if let Some(a) = &audio {
                            a.set_active(true);
                        }
                        n.set_state(muted || mic_check, deaf);
                        emit(Update::Room(network::Event::Ready { own_id: id, invite }));
                    }
                    network::Event::Members(list) => {
                        let next = list.iter().map(|m| m.id).collect::<HashSet<_>>();
                        for id in members.difference(&next) {
                            if let Some(a) = &audio {
                                a.clear_peer(*id);
                            }
                        }
                        members = next;
                        emit(Update::Room(network::Event::Members(list)));
                    }
                    network::Event::RoomClosed => {
                        drop(audio.take());
                        notify_room_closed(&settings, deaf);
                        emit(Update::Room(event));
                        return;
                    }
                    network::Event::Closed(_) => {
                        emit(Update::Room(event));
                        return;
                    }
                    network::Event::Reconnecting => {
                        ready = false;
                        if let Some(a) = &audio {
                            a.set_active(false);
                        }
                        emit(Update::Room(event));
                    }
                    event => emit(Update::Room(event)),
                }
            }
        }
        if let Some(a) = &audio {
            if let Some(warnings) = a.device_warnings(&mut audio_revision) {
                for (input, previous, current) in [
                    (true, &mut audio_warnings.input, warnings.input),
                    (false, &mut audio_warnings.output, warnings.output),
                ] {
                    if *previous != current {
                        previous.clone_from(&current);
                        emit(Update::AudioDevice {
                            input,
                            warning: current,
                        });
                    }
                }
            }
            for event in a.events.try_iter().take(96) {
                match event {
                    audio::Event::Encoded { seq, data } => {
                        if ready
                            && !muted
                            && !mic_check
                            && (!matches!(settings.mode, VoiceMode::PushToTalk) || held)
                        {
                            if let Some(n) = &net {
                                n.send_voice(seq, data);
                                spoke(own_id);
                            }
                        }
                    }
                    audio::Event::Level(value) => {
                        if mic_check
                            && level_at.elapsed() >= Duration::from_millis(65)
                            && (value - last_level).abs() > 0.002
                        {
                            level_at = Instant::now();
                            last_level = value;
                            emit(Update::Level(value));
                        }
                    }
                    audio::Event::Error(e) => emit(Update::Warning(e)),
                }
            }
        }
        speakers.retain(|_, at| at.elapsed() < Duration::from_secs(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, UdpSocket};

    #[test]
    fn guest_requests_closure_audio_without_waiting_for_a_ui_frame() {
        let wait = Duration::from_secs(6);
        let address = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap();
        let host = Network::host("Создатель".into(), address.port(), Some(address)).unwrap();
        let invite = loop {
            if let network::Event::Ready {
                invite: Some(key), ..
            } = host.events.recv_timeout(wait).unwrap()
            {
                break key;
            }
        };
        let guest = Network::join("Гость".into(), invite).unwrap();
        let (_commands, commands) = mpsc::channel();
        let (updates, events) = mpsc::channel();
        let (signal, signals) = mpsc::channel();
        let settings = AudioSettings {
            input_device: "noCensorSpeak test\0".into(),
            output_device: "Selected test headphones\0".into(),
            output_volume: 43,
            ..AudioSettings::default()
        };
        let worker = thread::spawn(move || {
            run(
                Some(guest),
                settings,
                commands,
                |update| {
                    updates.send(update).unwrap();
                },
                |settings, deaf| {
                    signal
                        .send((settings.output_device.clone(), settings.output_volume, deaf))
                        .unwrap();
                },
            );
        });
        while !matches!(
            events.recv_timeout(wait).unwrap(),
            Update::Room(network::Event::Ready { .. })
        ) {}
        drop(host);
        assert_eq!(
            signals.recv_timeout(wait).unwrap(),
            ("Selected test headphones\0".into(), 43, false)
        );
        worker.join().unwrap();
        assert_eq!(
            events
                .try_iter()
                .filter(|e| matches!(e, Update::Room(network::Event::RoomClosed)))
                .count(),
            1
        );
    }
}
