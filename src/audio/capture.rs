use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::Arc;
use std::thread::Thread;

use cpal::traits::{DeviceTrait, StreamTrait};
use cpal::{FromSample, Sample, SizedSample, Stream, StreamConfig};
use rtrb::{Consumer, RingBuffer};

use super::automatic::AutomaticGain;
use super::codec::{self, PcmFrame, FRAME, MAX_PACKET, RATE};
use super::device::with_format;
use super::resample::Resampler;
use super::vad::{self, NoiseGate, VoiceGate};
use super::{Controls, Event, Shared, VoiceMode};

const BLOCK: usize = 128;
const RING_BLOCKS: usize = 64;

struct Recorded {
    generation: u64,
    buffer: [f32; BLOCK],
    len: usize,
}

pub(super) struct Capture {
    _stream: Stream,
    input: Consumer<Recorded>,
    rate: u32,
    pub(super) fault: Arc<AtomicBool>,
    pub(super) callbacks: Arc<AtomicU64>,
}

impl Capture {
    pub(super) fn open(
        device: cpal::Device,
        shared: Arc<Shared>,
        wake: Thread,
    ) -> Result<Self, String> {
        let config = device
            .default_input_config()
            .map_err(|error| error.to_string())?;
        with_format!(
            config.sample_format(),
            open(device, config.into(), shared, wake)
        )
    }
}

fn open<T>(
    device: cpal::Device,
    config: StreamConfig,
    shared: Arc<Shared>,
    wake: Thread,
) -> Result<Capture, String>
where
    T: SizedSample,
    f32: FromSample<T>,
{
    let channels = usize::from(config.channels);
    let rate = config.sample_rate.0;
    if channels == 0 || rate < 1_000 {
        return Err("недопустимый формат ввода".to_string());
    }

    let (mut producer, input) = RingBuffer::new(RING_BLOCKS);
    let fault = Arc::new(AtomicBool::new(false));
    let callback_fault = Arc::clone(&fault);
    let callbacks = Arc::new(AtomicU64::new(0));
    let progress = Arc::clone(&callbacks);
    let error_wake = wake.clone();
    let stream = device
        .build_input_stream(
            &config,
            move |input: &[T], _| {
                let first = progress.fetch_add(1, Ordering::Relaxed) == 0;
                let generation = shared.capture_route.load(Ordering::Acquire);
                if generation % 2 == 0 {
                    if first {
                        wake.unpark();
                    }
                    return;
                }
                for block in input.chunks(BLOCK * channels) {
                    let mut recorded = Recorded {
                        generation,
                        buffer: [0.0; BLOCK],
                        len: block.len() / channels,
                    };
                    for (samples, output) in block.chunks_exact(channels).zip(&mut recorded.buffer)
                    {
                        *output = samples.iter().copied().map(f32::from_sample).sum::<f32>()
                            / channels as f32;
                    }
                    if producer.push(recorded).is_err() {
                        break;
                    }
                }
                wake.unpark();
            },
            move |_| {
                callback_fault.store(true, Ordering::Release);
                error_wake.unpark();
            },
            None,
        )
        .map_err(|error| error.to_string())?;
    stream.play().map_err(|error| error.to_string())?;
    Ok(Capture {
        _stream: stream,
        input,
        rate,
        fault,
        callbacks,
    })
}

pub(super) struct Processor {
    encoder: opus::Encoder,
    gate: VoiceGate,
    noise: NoiseGate,
    automatic: AutomaticGain,
    frame: PcmFrame,
    used: usize,
    sequence: u32,
    meter_frames: u8,
    meter_peak: f32,
    resampler: Resampler,
    input_rate: u32,
}

impl Processor {
    pub(super) fn new() -> Result<Self, opus::Error> {
        Ok(Self {
            encoder: codec::encoder()?,
            gate: VoiceGate::new(),
            noise: NoiseGate::new(),
            automatic: AutomaticGain::new(),
            frame: [0.0; FRAME],
            used: 0,
            sequence: 0,
            meter_frames: 0,
            meter_peak: 0.0,
            resampler: Resampler::new(RATE, RATE),
            input_rate: RATE,
        })
    }

    pub(super) fn reset(&mut self, new_session: bool) {
        if new_session {
            self.sequence = 0;
            self.reset_automatic_gain();
        }
        self.used = 0;
        self.meter_frames = 0;
        self.meter_peak = 0.0;
        self.gate.reset();
        self.noise = NoiseGate::new();
        self.resampler.reset();
        let _ = self.encoder.reset_state();
    }

    pub(super) fn reset_automatic_gain(&mut self) {
        self.automatic = AutomaticGain::new();
    }

    pub(super) fn tune(&mut self, bitrate: u32, loss: f32) {
        // The values are bounded by the codec configuration.
        let _ = codec::tune(&mut self.encoder, bitrate, loss);
    }

    pub(super) fn drain(
        &mut self,
        capture: &mut Capture,
        controls: &Controls,
        shared: &Shared,
        events: &SyncSender<Event>,
        mut preview: impl FnMut(PcmFrame),
    ) {
        if capture.rate != self.input_rate {
            self.input_rate = capture.rate;
            self.resampler = Resampler::new(capture.rate, RATE);
        }
        if capture.input.slots() >= RING_BLOCKS / 2 {
            // Avoid playing or sending old microphone data after a worker stall.
            while capture.input.slots() > RING_BLOCKS / 4 {
                let _ = capture.input.pop();
            }
            self.reset(false);
        }

        let route = controls.capture_route;
        let gain = if controls.settings.automatic_gain {
            1.0
        } else {
            f32::from(controls.settings.microphone_volume) / 100.0
        };
        while let Ok(recorded) = capture.input.pop() {
            if route % 2 == 0 || recorded.generation != route {
                continue;
            }
            for sample in &recorded.buffer[..recorded.len] {
                // A driver-provided float can be non-finite.
                let sample = if sample.is_finite() {
                    (*sample * gain).clamp(-1.0, 1.0)
                } else {
                    0.0
                };
                let mut completed = None;
                let (frame, used) = (&mut self.frame, &mut self.used);
                self.resampler.push(sample, |sample| {
                    frame[*used] = sample;
                    *used += 1;
                    if *used == FRAME {
                        completed = Some(*frame);
                        *used = 0;
                    }
                });
                if let Some(frame) = completed {
                    self.process_frame(frame, controls, shared, events, &mut preview);
                }
            }
        }
    }

    fn process_frame(
        &mut self,
        mut frame: PcmFrame,
        controls: &Controls,
        shared: &Shared,
        events: &SyncSender<Event>,
        preview: &mut impl FnMut(PcmFrame),
    ) {
        let route = controls.capture_route;
        if route % 2 == 0 || shared.capture_route.load(Ordering::Acquire) != route {
            return;
        }
        if controls.settings.noise_suppression {
            let signal = vad::rms(&frame);
            self.noise.apply(&mut frame, signal);
        }
        let raw_level = vad::rms(&frame);
        let raw_meter = vad::level(raw_level);
        let (meter, threshold) = if controls.settings.automatic_gain {
            let threshold = self.automatic.apply(&mut frame, raw_level);
            (vad::level(vad::rms(&frame)), vad::level(threshold))
        } else {
            (raw_meter, controls.settings.vad_threshold)
        };
        self.meter_peak = self.meter_peak.max(meter);
        self.meter_frames += 1;
        if self.meter_frames == 3 {
            let _ = events.try_send(Event::Level(self.meter_peak));
            self.meter_frames = 0;
            self.meter_peak = 0.0;
        }
        if controls.mic_check {
            preview(frame);
            return;
        }

        let (encoder, sequence) = (&mut self.encoder, &mut self.sequence);
        let mut transmit = |pcm: &PcmFrame| {
            if shared.capture_route.load(Ordering::Acquire) != route {
                return;
            }
            let mut packet = [0; MAX_PACKET];
            match encoder.encode_float(pcm, &mut packet) {
                Ok(size) if size > 2 && shared.capture_route.load(Ordering::Acquire) == route => {
                    let event = Event::Encoded {
                        seq: *sequence,
                        data: packet[..size].to_vec(),
                    };
                    *sequence = sequence.wrapping_add(1);
                    let _ = events.try_send(event);
                }
                Ok(_) => { /* A DTX marker does not advance the wire sequence. */ }
                Err(error) => {
                    let _ = events.try_send(Event::Error(format!("Кодирование Opus: {error}")));
                }
            }
        };
        if controls.settings.mode == VoiceMode::VoiceActivity {
            self.gate.process(frame, raw_meter, threshold, transmit);
        } else {
            transmit(&frame);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;
    use crate::audio::{Audio, AudioSettings};

    #[test]
    fn mic_check_while_muted_routes_audio_only_to_preview() {
        let audio = Audio::start(AudioSettings::default()).unwrap();
        let (events, received) = mpsc::sync_channel(8);
        let mut processor = Processor::new().unwrap();
        let controls = Controls {
            settings: AudioSettings {
                automatic_gain: false,
                ..AudioSettings::default()
            },
            active: true,
            muted: true,
            mic_check: true,
            capture_route: 3,
            ..Controls::default()
        };
        assert!(controls.capture_enabled());
        assert!(controls.output_open());
        audio.shared.capture_route.store(3, Ordering::Release);

        let frame = [0.25; FRAME];
        let mut previews = 0;
        let mut preview = |played: PcmFrame| {
            assert_eq!(played, frame);
            previews += 1;
        };
        for _ in 0..3 {
            processor.process_frame(frame, &controls, &audio.shared, &events, &mut preview);
        }
        assert!(matches!(received.try_recv(), Ok(Event::Level(value)) if value > 0.5));
        assert!(received.try_recv().is_err());

        audio.shared.capture_route.store(4, Ordering::Release);
        processor.process_frame(frame, &controls, &audio.shared, &events, &mut preview);
        assert_eq!(previews, 3);
        assert!(received.try_recv().is_err());
    }

    #[test]
    fn push_to_talk_stops_when_the_capture_route_changes() {
        let audio = Audio::start(AudioSettings::default()).unwrap();
        let (events, received) = mpsc::sync_channel(8);
        let mut processor = Processor::new().unwrap();
        let mut controls = Controls {
            settings: AudioSettings {
                mode: VoiceMode::PushToTalk,
                ..AudioSettings::default()
            },
            active: true,
            ptt: true,
            capture_route: 3,
            ..Controls::default()
        };
        assert!(controls.capture_enabled());
        let frame = std::array::from_fn(|i| (i as f32 * 0.05).sin() * 0.3);
        audio.shared.capture_route.store(3, Ordering::Release);
        let mut no_preview = |_| panic!("Voice captured in a room was routed to preview");
        processor.process_frame(frame, &controls, &audio.shared, &events, &mut no_preview);
        assert!(
            matches!(received.try_recv(), Ok(Event::Encoded { seq: 0, data }) if !data.is_empty())
        );

        audio.shared.capture_route.store(4, Ordering::Release);
        processor.process_frame(frame, &controls, &audio.shared, &events, &mut no_preview);
        assert!(received.try_recv().is_err());
        controls.ptt = false;
        assert!(!controls.capture_enabled());
    }
}
