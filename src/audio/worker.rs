use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::mpsc::SyncSender;
use std::sync::Arc;
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use super::capture::{Capture, Processor};
use super::device::Route;
use super::mixer::{Incoming, Mixer};
use super::playback::Playback;
use super::{Controls, Event, Shared, MAX_INCOMING};

const DEVICE_RETRY: Duration = Duration::from_secs(1);
const STREAM_RETRY: Duration = Duration::from_millis(250);
const CODEC_TUNE_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default)]
struct Retry {
    at: Option<Instant>,
    warning: Option<String>,
}

impl Retry {
    fn due(&self, now: Instant) -> bool {
        self.at.is_none_or(|retry| retry <= now)
    }

    fn fail(&mut self, now: Instant, delay: Duration, warning: String) {
        self.at = Some(now + delay);
        self.warning = Some(warning);
    }

    fn retry_now(&mut self) {
        self.at = None;
    }

    fn resolved(&mut self) {
        *self = Self::default();
    }
}

pub(super) fn run(shared: Arc<Shared>, events: SyncSender<Event>) {
    let processor = Processor::new()
        .map_err(|error| {
            let _ = events.try_send(Event::Error(format!("Инициализация Opus: {error}")));
        })
        .ok();
    let mut worker = Worker {
        settings: Controls::default(),
        revision: 0,
        capture: None,
        playback: None,
        processor,
        capture_device: Route::default(),
        playback_device: Route::default(),
        capture_retry: Retry::default(),
        playback_retry: Retry::default(),
        mixer: Mixer::new(),
        tune_at: Instant::now(),
        batch: VecDeque::with_capacity(MAX_INCOMING),
    };
    let wake = thread::current();
    while shared.running.load(Ordering::Acquire) {
        worker.refresh(&shared, &events);
        worker.open_devices(&shared, &events, &wake);
        shared.device_status.publish(
            &worker.capture_retry.warning,
            &worker.playback_retry.warning,
        );
        let deadline = worker.process(&shared, &events);
        if let Some(deadline) = deadline {
            thread::park_timeout(deadline.saturating_duration_since(Instant::now()));
        } else {
            thread::park();
        }
    }
}

struct Worker {
    settings: Controls,
    revision: u64,
    capture: Option<Capture>,
    playback: Option<Playback>,
    processor: Option<Processor>,
    capture_device: Route,
    playback_device: Route,
    capture_retry: Retry,
    playback_retry: Retry,
    mixer: Mixer,
    tune_at: Instant,
    batch: VecDeque<Incoming>,
}

impl Worker {
    fn refresh(&mut self, shared: &Shared, events: &SyncSender<Event>) {
        if self.revision == shared.revision.load(Ordering::Acquire) {
            return;
        }
        let Ok(mut controls) = shared.controls.lock() else {
            return;
        };
        let removed = std::mem::take(&mut controls.removed);
        let cue = controls.cue.take();
        let settings = controls.clone();
        self.revision = shared.revision.load(Ordering::Acquire);
        drop(controls);

        if self.settings.capture_route != settings.capture_route {
            if let Some(processor) = &mut self.processor {
                processor.reset(self.settings.session != settings.session);
                if self.settings.input_device != settings.input_device
                    || self.settings.settings.automatic_gain != settings.settings.automatic_gain
                {
                    processor.reset_automatic_gain();
                }
            }
            self.mixer.clear_preview();
            let _ = events.try_send(Event::Level(0.0));
        }
        if self.settings.input_device != settings.input_device || !settings.input_open() {
            self.capture = None;
            self.capture_device.stop();
            self.capture_retry.retry_now();
        }
        if self.settings.input_device != settings.input_device {
            self.capture_device.clear_selection();
        }
        if !settings.input_open() {
            self.capture_retry.resolved();
        }
        if self.settings.output_route != settings.output_route || !settings.output_open() {
            self.playback = None;
            self.playback_device.stop();
            self.playback_retry.retry_now();
            self.mixer.reset();
        }
        if self.settings.output_device != settings.output_device {
            self.playback_device.clear_selection();
        }
        if !settings.output_open() {
            self.playback_retry.resolved();
        }
        if self.settings.settings.bitrate != settings.settings.bitrate
            || self.settings.session != settings.session
        {
            self.tune_at = Instant::now();
        }
        for id in removed {
            self.mixer.clear_peer(id);
        }
        if let Some(cue) = cue.filter(|_| settings.accept_remote()) {
            self.mixer.cues.start(cue, Instant::now());
        }
        self.settings = settings;
    }

    fn open_devices(&mut self, shared: &Arc<Shared>, events: &SyncSender<Event>, wake: &Thread) {
        let now = Instant::now();
        let input_name = &self.settings.settings.input_device;
        let output_name = &self.settings.settings.output_device;
        let input_changed = self.capture.as_ref().is_some_and(|capture| {
            self.capture_device.needs_reopen(
                input_name,
                true,
                now,
                capture.callbacks.load(Ordering::Relaxed),
            )
        });
        let output_changed = self.playback.as_ref().is_some_and(|playback| {
            self.playback_device.needs_reopen(
                output_name,
                false,
                now,
                playback.callbacks.load(Ordering::Relaxed),
            )
        });
        let capture_failed = self
            .capture
            .as_ref()
            .is_some_and(|capture| capture.fault.load(Ordering::Acquire));
        let playback_failed = self
            .playback
            .as_ref()
            .is_some_and(|playback| playback.fault.load(Ordering::Acquire));
        if capture_failed || input_changed {
            self.capture = None;
            self.capture_device.stop();
            if let Some(processor) = &mut self.processor {
                processor.reset(false);
                processor.reset_automatic_gain();
            }
            self.mixer.clear_preview();
            let _ = events.try_send(Event::Level(0.0));
            if input_changed {
                self.capture_retry.retry_now();
            } else {
                self.capture_retry.fail(
                    now,
                    STREAM_RETRY,
                    "Подключение к микрофону прервано".into(),
                );
            }
        }
        if playback_failed || output_changed {
            self.playback = None;
            self.playback_device.stop();
            self.mixer.reset();
            if output_changed {
                self.playback_retry.retry_now();
            } else {
                self.playback_retry.fail(
                    now,
                    STREAM_RETRY,
                    "Подключение к устройству вывода прервано".into(),
                );
            }
        }
        if self.settings.input_open()
            && self.processor.is_some()
            && self.capture.is_none()
            && self.capture_retry.due(now)
        {
            let capture = self
                .capture_device
                .select(input_name, true)
                .and_then(|device| Capture::open(device, Arc::clone(shared), wake.clone()));
            match capture {
                Ok(capture) => {
                    self.capture = Some(capture);
                    self.capture_device.opened(now);
                    self.capture_retry.retry_now();
                }
                Err(error) => {
                    self.capture_retry
                        .fail(now, DEVICE_RETRY, format!("Микрофон: {error}"))
                }
            }
        }
        if self.settings.output_open() && self.playback.is_none() && self.playback_retry.due(now) {
            let playback = self
                .playback_device
                .select(output_name, false)
                .and_then(|device| {
                    Playback::open(
                        device,
                        Arc::clone(shared),
                        wake.clone(),
                        self.settings.output_route,
                    )
                });
            match playback {
                Ok(playback) => {
                    self.playback = Some(playback);
                    self.playback_device.opened(now);
                    self.playback_retry.retry_now();
                }
                Err(error) => {
                    self.playback_retry
                        .fail(now, DEVICE_RETRY, format!("Воспроизведение: {error}"))
                }
            }
        }
        if self.capture_retry.warning.is_some()
            && self
                .capture
                .as_ref()
                .is_some_and(|capture| capture.callbacks.load(Ordering::Relaxed) != 0)
        {
            self.capture_retry.resolved();
        }
        if self.playback_retry.warning.is_some()
            && self
                .playback
                .as_ref()
                .is_some_and(|playback| playback.callbacks.load(Ordering::Relaxed) != 0)
        {
            self.playback_retry.resolved();
        }
    }

    fn process(&mut self, shared: &Shared, events: &SyncSender<Event>) -> Option<Instant> {
        if let Ok(mut incoming) = shared.incoming.lock() {
            std::mem::swap(&mut *incoming, &mut self.batch);
        }
        if self.playback.is_some() && self.settings.accept_remote() {
            for packet in self.batch.drain(..) {
                self.mixer.receive(packet);
            }
        }
        self.batch.clear();
        if let (Some(capture), Some(processor)) = (&mut self.capture, &mut self.processor) {
            let now = Instant::now();
            if now >= self.tune_at {
                // Measured receive loss is a congestion signal on the shared voice path.
                processor.tune(self.settings.settings.bitrate, self.mixer.loss(now));
                self.tune_at = now + CODEC_TUNE_INTERVAL;
            }
            let mixer = &mut self.mixer;
            let monitoring = self.settings.mic_check && self.playback.is_some();
            processor.drain(capture, &self.settings, shared, events, |pcm| {
                if monitoring {
                    mixer.preview(pcm);
                }
            });
        }

        let mut playback_deadline = None;
        if let Some(playback) = &mut self.playback {
            let now = Instant::now();
            if let Some(due) = self.mixer.deadline(now) {
                if due <= now && playback.ready() {
                    let gain = f32::from(self.settings.settings.output_volume) / 100.0;
                    playback.queue(self.mixer.mix(now, gain, &self.settings.gains));
                    playback_deadline = self.mixer.deadline(now);
                } else {
                    playback_deadline = Some(due.max(now + Duration::from_millis(2)));
                }
            }
        }
        [
            playback_deadline,
            self.capture_retry.at,
            self.playback_retry.at,
            self.capture_device.probe_at(),
            self.playback_device.probe_at(),
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::DeviceStatus;

    #[test]
    fn retry_and_recovery_update_only_the_affected_device_warning() {
        let now = Instant::now();
        let status = DeviceStatus::default();
        let (mut input, mut output) = (Retry::default(), Retry::default());
        let mut revision = 0;
        assert!(status.read(&mut revision).is_none());

        input.fail(now, DEVICE_RETRY, "microphone unavailable".into());
        output.fail(now, STREAM_RETRY, "headphones disconnected".into());
        status.publish(&input.warning, &output.warning);
        let warnings = status.read(&mut revision).unwrap();
        assert_eq!(warnings.input.as_deref(), Some("microphone unavailable"));
        assert_eq!(warnings.output.as_deref(), Some("headphones disconnected"));
        assert!(!output.due(now));
        assert!(output.due(now + STREAM_RETRY));
        assert!(!input.due(now + STREAM_RETRY));

        output.retry_now();
        assert!(output.due(now));
        status.publish(&input.warning, &output.warning);
        assert!(status.read(&mut revision).is_none());

        output.resolved();
        status.publish(&input.warning, &output.warning);
        let warnings = status.read(&mut revision).unwrap();
        assert_eq!(warnings.input.as_deref(), Some("microphone unavailable"));
        assert_eq!(warnings.output, None);

        input.resolved();
        status.publish(&input.warning, &output.warning);
        let warnings = status.read(&mut revision).unwrap();
        assert_eq!(warnings.input, None);
        assert_eq!(warnings.output, None);
    }
}
