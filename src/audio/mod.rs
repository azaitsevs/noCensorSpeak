mod automatic;
mod capture;
mod codec;
mod cues;
mod device;
mod jitter;
mod mixer;
mod notification;
mod playback;
mod resample;
mod vad;
mod worker;

pub const MAX_PEER_PERCENT: i32 = 400;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::{self, Thread};
use std::time::Instant;

use serde::{Deserialize, Serialize};

pub(crate) use cues::Cue;
use mixer::Incoming;
pub(crate) use notification::notify_departure;
pub(crate) use notification::notify_room_closed;

const MAX_INCOMING: usize = 64;
const EVENT_QUEUE: usize = 64;

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceMode {
    #[default]
    VoiceActivity,
    PushToTalk,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct AudioSettings {
    pub input_device: String,
    pub output_device: String,
    pub microphone_volume: u16,
    #[serde(default)]
    pub automatic_gain: bool,
    pub output_volume: u16,
    pub mode: VoiceMode,
    pub vad_threshold: f32,
    pub push_to_talk_key: String,
    pub noise_suppression: bool,
    pub bitrate: u32,
}

impl Default for AudioSettings {
    fn default() -> Self {
        Self {
            input_device: device::DEFAULT_DEVICE.to_string(),
            output_device: device::DEFAULT_DEVICE.to_string(),
            microphone_volume: 100,
            automatic_gain: true,
            output_volume: 100,
            mode: VoiceMode::VoiceActivity,
            vad_threshold: 0.35,
            push_to_talk_key: "V".to_string(),
            noise_suppression: false,
            bitrate: 24_000,
        }
    }
}

impl AudioSettings {
    fn bounded(mut self) -> Self {
        self.microphone_volume = self.microphone_volume.min(200);
        self.output_volume = self.output_volume.min(200);
        self.bitrate = self.bitrate.clamp(16_000, 32_000);
        self.vad_threshold = if self.vad_threshold.is_finite() {
            self.vad_threshold.clamp(0.0, 1.0)
        } else {
            0.35
        };
        self
    }
}

pub enum Event {
    Encoded { seq: u32, data: Vec<u8> },
    Level(f32),
    Error(String),
}

#[derive(Clone, Default)]
pub(crate) struct DeviceWarnings {
    pub(crate) input: Option<String>,
    pub(crate) output: Option<String>,
}

#[derive(Default)]
struct DeviceStatus {
    warnings: Mutex<DeviceWarnings>,
    revision: AtomicU64,
}

impl DeviceStatus {
    fn read(&self, revision: &mut u64) -> Option<DeviceWarnings> {
        if *revision == self.revision.load(Ordering::Acquire) {
            return None;
        }
        let warnings = self.warnings.lock().ok()?;
        *revision = self.revision.load(Ordering::Relaxed);
        Some(warnings.clone())
    }

    fn publish(&self, input: &Option<String>, output: &Option<String>) {
        let Ok(mut warnings) = self.warnings.lock() else {
            return;
        };
        if &warnings.input != input || &warnings.output != output {
            warnings.input.clone_from(input);
            warnings.output.clone_from(output);
            self.revision.fetch_add(1, Ordering::Release);
        }
    }
}

#[derive(Clone, Default)]
struct Controls {
    cue: Option<Cue>,
    settings: AudioSettings,
    active: bool,
    muted: bool,
    deaf: bool,
    ptt: bool,
    mic_check: bool,
    session: u64,
    input_device: u64,
    output_device: u64,
    capture_route: u64,
    output_route: u64,
    gains: HashMap<u64, f32>,
    removed: HashSet<u64>,
}

impl Controls {
    fn input_open(&self) -> bool {
        self.mic_check || (self.active && !self.muted)
    }

    fn capture_enabled(&self) -> bool {
        self.mic_check
            || (self.input_open() && (self.settings.mode == VoiceMode::VoiceActivity || self.ptt))
    }

    fn output_open(&self) -> bool {
        self.mic_check || self.accept_remote()
    }

    fn accept_remote(&self) -> bool {
        self.active && !self.deaf
    }
}

struct Shared {
    controls: Mutex<Controls>,
    revision: AtomicU64,
    capture_route: AtomicU64,
    output_route: AtomicU64,
    accept_remote: AtomicBool,
    running: AtomicBool,
    incoming: Mutex<VecDeque<Incoming>>,
    device_status: DeviceStatus,
}

pub struct Audio {
    pub events: Receiver<Event>,
    worker: Thread,
    shared: Arc<Shared>,
}

impl Audio {
    pub fn start(settings: AudioSettings) -> Result<Self, String> {
        let (sender, events) = mpsc::sync_channel(EVENT_QUEUE);
        let shared = Arc::new(Shared {
            controls: Mutex::new(Controls {
                settings: settings.bounded(),
                ..Controls::default()
            }),
            revision: AtomicU64::new(1),
            capture_route: AtomicU64::new(0),
            output_route: AtomicU64::new(0),
            accept_remote: AtomicBool::new(false),
            running: AtomicBool::new(true),
            incoming: Mutex::new(VecDeque::with_capacity(MAX_INCOMING)),
            device_status: DeviceStatus::default(),
        });
        let state = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("nocensorspeak-audio".into())
            .spawn(move || worker::run(state, sender))
            .map_err(|error| error.to_string())?;
        Ok(Self {
            events,
            worker: worker.thread().clone(),
            shared,
        })
    }

    pub fn cue(&self, cue: Cue) {
        self.change(|controls| {
            if !controls.accept_remote() || controls.settings.output_volume == 0 {
                return false;
            }
            controls.cue = Some(cue);
            true
        });
    }

    pub fn set_active(&self, active: bool) {
        self.change(|controls| {
            if controls.active == active {
                return false;
            }
            controls.active = active;
            controls.session = controls.session.wrapping_add(1);
            controls.gains.clear();
            controls.removed.clear();
            true
        });
    }

    pub(crate) fn device_warnings(&self, revision: &mut u64) -> Option<DeviceWarnings> {
        self.shared.device_status.read(revision)
    }

    pub fn set_state(&self, muted: bool, deaf: bool, ptt: bool) {
        self.change(|controls| {
            if (controls.muted, controls.deaf, controls.ptt) == (muted, deaf, ptt) {
                return false;
            }
            (controls.muted, controls.deaf, controls.ptt) = (muted, deaf, ptt);
            true
        });
    }

    pub fn set_mic_check(&self, enabled: bool) {
        self.change(|controls| {
            if controls.mic_check == enabled {
                return false;
            }
            controls.mic_check = enabled;
            true
        });
    }

    pub fn update(&self, settings: AudioSettings) {
        let settings = settings.bounded();
        self.change(|controls| {
            if controls.settings == settings {
                return false;
            }
            if controls.settings.input_device != settings.input_device {
                controls.input_device = controls.input_device.wrapping_add(1);
            }
            if controls.settings.output_device != settings.output_device {
                controls.output_device = controls.output_device.wrapping_add(1);
            }
            controls.settings = settings;
            true
        });
    }

    pub fn set_peer_gain(&self, id: u64, gain: f32) {
        if !gain.is_finite() {
            return;
        }
        let gain = gain.clamp(0.0, MAX_PEER_PERCENT as f32 / 100.0);
        self.change(|controls| controls.gains.insert(id, gain) != Some(gain));
    }

    pub fn clear_peer(&self, id: u64) {
        if let Ok(mut incoming) = self.shared.incoming.lock() {
            incoming.retain(|packet| packet.id != id);
        }
        self.change(|controls| {
            controls.gains.remove(&id);
            controls.removed.insert(id)
        });
    }

    pub fn play(&self, id: u64, seq: u32, data: Vec<u8>) {
        if data.is_empty() || data.len() > codec::MAX_PACKET {
            return;
        }
        if let Ok(mut incoming) = self.shared.incoming.lock() {
            if !self.shared.accept_remote.load(Ordering::Acquire) {
                return;
            }
            if incoming.len() == MAX_INCOMING {
                incoming.pop_front();
            }
            incoming.push_back(Incoming {
                id,
                seq,
                data,
                arrival: Instant::now(),
            });
        }
        self.worker.unpark();
    }

    fn change(&self, edit: impl FnOnce(&mut Controls) -> bool) {
        let Ok(mut controls) = self.shared.controls.lock() else {
            return;
        };
        let old_capture = controls.capture_enabled();
        let old_output = controls.output_open();
        let old_remote = controls.accept_remote();
        let old_session = controls.session;
        let old_check = controls.mic_check;
        let old_mode = controls.settings.mode;
        let old_automatic_gain = controls.settings.automatic_gain;
        let old_input_device = controls.input_device;
        let old_output_device = controls.output_device;
        if !edit(&mut controls) {
            return;
        }

        let session_changed = old_session != controls.session;
        let capture = controls.capture_enabled();
        let output = controls.output_open();
        let remote = controls.accept_remote();
        if session_changed
            || old_capture != capture
            || old_check != controls.mic_check
            || old_mode != controls.settings.mode
            || old_input_device != controls.input_device
            || old_automatic_gain != controls.settings.automatic_gain
        {
            controls.capture_route = next_route(controls.capture_route, capture);
            self.shared
                .capture_route
                .store(controls.capture_route, Ordering::Release);
        }
        if session_changed
            || old_output != output
            || old_remote != remote
            || old_output_device != controls.output_device
        {
            controls.output_route = next_route(controls.output_route, output);
            self.shared
                .output_route
                .store(controls.output_route, Ordering::Release);
        }
        if session_changed || old_remote != remote || old_output_device != controls.output_device {
            self.shared.accept_remote.store(remote, Ordering::Release);
            if let Ok(mut incoming) = self.shared.incoming.lock() {
                incoming.clear();
            }
        }
        self.shared.revision.fetch_add(1, Ordering::Release);
        self.worker.unpark();
    }
}

impl Drop for Audio {
    fn drop(&mut self) {
        self.shared.capture_route.store(0, Ordering::Release);
        self.shared.output_route.store(0, Ordering::Release);
        self.shared.running.store(false, Ordering::Release);
        self.worker.unpark();
    }
}

fn next_route(route: u64, enabled: bool) -> u64 {
    (route & !1).wrapping_add(2) | u64::from(enabled)
}

pub fn input_devices() -> Vec<String> {
    device::names(true)
}

pub fn output_devices() -> Vec<String> {
    device::names(false)
}

pub fn automatic_settings() -> (AudioSettings, bool, bool) {
    let (input_device, input_available) = device::automatic(true);
    let (output_device, output_available) = device::automatic(false);
    let settings = AudioSettings {
        input_device,
        output_device,
        ..AudioSettings::default()
    };
    (settings, input_available, output_available)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_settings_enable_automatic_gain_and_legacy_profiles_keep_manual_adjustments() {
        assert!(AudioSettings::default().automatic_gain);
        let legacy: AudioSettings =
            toml::from_str("microphone_volume = 75\nvad_threshold = 0.17").unwrap();
        assert!(!legacy.automatic_gain);
        assert_eq!(legacy.microphone_volume, 75);
        assert_eq!(legacy.vad_threshold, 0.17);
    }
}
