use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use cpal::traits::{DeviceTrait, StreamTrait};
use cpal::{FromSample, SizedSample, StreamConfig};

use super::device::{select, with_format};
use super::resample::Resampler;
use super::AudioSettings;

const SOURCE_RATE: u32 = 22_050;
const ENGINE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PLAYBACK_TAIL: Duration = Duration::from_secs(1);
static PLAYING: AtomicBool = AtomicBool::new(false);

pub(crate) fn notify_room_closed(settings: &AudioSettings, deaf: bool) {
    standalone(settings, deaf, None);
}

// These cues outlive the room audio stream (local deafen or disconnect).
pub(crate) fn notify_departure(settings: &AudioSettings, deaf: bool, cue: super::Cue) {
    standalone(settings, deaf, Some(cue));
}

fn standalone(settings: &AudioSettings, deaf: bool, cue: Option<super::Cue>) {
    let Some((device, gain)) = route(settings, deaf) else {
        return;
    };
    if PLAYING.swap(true, Ordering::AcqRel) {
        return;
    }
    let reset = PlaybackGuard;
    let device = device.to_owned();
    let _ = thread::Builder::new()
        .name("nocensorspeak-room-cue".into())
        .spawn(move || {
            let _reset = reset;
            let _ = play(&device, gain, cue);
        });
}

struct PlaybackGuard;

impl Drop for PlaybackGuard {
    fn drop(&mut self) {
        PLAYING.store(false, Ordering::Release);
    }
}

fn route(settings: &AudioSettings, deaf: bool) -> Option<(&str, f32)> {
    (!deaf && settings.output_volume != 0).then_some((
        settings.output_device.as_str(),
        f32::from(settings.output_volume.min(200)) / 100.0,
    ))
}

fn chime() -> Vec<f32> {
    let note_samples = SOURCE_RATE as usize * 140 / 1000;
    let gap_samples = SOURCE_RATE as usize * 35 / 1000;
    let mut samples = Vec::with_capacity(2 * note_samples + gap_samples);
    for frequency in [660.0, 440.0] {
        if !samples.is_empty() {
            samples.resize(samples.len() + gap_samples, 0.0);
        }
        for index in 0..note_samples {
            let phase = index as f32 * std::f32::consts::TAU * frequency / SOURCE_RATE as f32;
            let progress = index as f32 / (note_samples - 1) as f32;
            let envelope = (std::f32::consts::PI * progress).sin().powi(2);
            samples.push(0.28 * phase.sin() * envelope);
        }
    }
    samples
}

fn play(name: &str, gain: f32, cue: Option<super::Cue>) -> Result<(), String> {
    let device = select(name, false)?;
    let config = device
        .default_output_config()
        .map_err(|error| error.to_string())?;
    let rate = config.sample_rate().0;
    if !(1000..=384_000).contains(&rate) || config.channels() == 0 {
        return Err("недопустимый формат вывода".into());
    }
    let samples = if let Some(cue) = cue {
        resample(cue.samples().collect(), super::codec::RATE, rate, gain)
    } else {
        prepare(chime(), rate, gain)
    };
    with_format!(
        config.sample_format(),
        play_native(device, config.into(), samples)
    )
}

fn prepare(source: Vec<f32>, rate: u32, gain: f32) -> Vec<f32> {
    resample(source, SOURCE_RATE, rate, gain)
}

fn resample(source: Vec<f32>, source_rate: u32, rate: u32, gain: f32) -> Vec<f32> {
    let maximum = (source.len() as u64 * u64::from(rate)).div_ceil(u64::from(source_rate));
    let mut samples = Vec::with_capacity(maximum as usize);
    let mut resampler = Resampler::new(source_rate, rate);
    for sample in source {
        resampler.push(sample, |sample| {
            samples.push((sample * gain).clamp(-1.0, 1.0))
        });
    }
    samples
}

fn play_native<T>(
    device: cpal::Device,
    config: StreamConfig,
    samples: Vec<f32>,
) -> Result<(), String>
where
    T: SizedSample + FromSample<f32>,
{
    let sample_rate = f64::from(config.sample_rate.0);
    let channels = usize::from(config.channels);
    let duration = Duration::from_secs_f64(samples.len() as f64 / sample_rate);
    let mut samples = samples.into_iter();
    let mut finished = false;
    let (completion, done) = mpsc::sync_channel(1);
    let fault = completion.clone();
    let stream = device
        .build_output_stream(
            &config,
            move |output: &mut [T], info| {
                let remaining = samples.len();
                for frame in output.chunks_mut(channels) {
                    frame.fill(T::from_sample(samples.next().unwrap_or_default()));
                }
                if !finished && samples.len() == 0 {
                    finished = true;
                    let timestamp = info.timestamp();
                    let buffered = timestamp
                        .playback
                        .duration_since(&timestamp.callback)
                        .unwrap_or_default();
                    let final_block = Duration::from_secs_f64(remaining as f64 / sample_rate);
                    let _ = completion.try_send((buffered + final_block).min(MAX_PLAYBACK_TAIL));
                }
            },
            move |_| {
                let _ = fault.try_send(Duration::ZERO);
            },
            None,
        )
        .map_err(|error| error.to_string())?;
    stream.play().map_err(|error| error.to_string())?;
    if let Ok(tail) = done.recv_timeout(duration + ENGINE_TIMEOUT) {
        thread::sleep(tail);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_cue_uses_only_selected_output_and_respects_deaf_and_volume() {
        let mut settings = AudioSettings {
            input_device: "Microphone".into(),
            output_device: "Headphones".into(),
            output_volume: 75,
            ..AudioSettings::default()
        };
        assert_eq!(route(&settings, false), Some(("Headphones", 0.75)));
        assert_eq!(route(&settings, true), None);
        settings.output_volume = 0;
        assert_eq!(route(&settings, false), None);
        settings.output_volume = u16::MAX;
        assert_eq!(route(&settings, false), Some(("Headphones", 2.0)));
    }

    #[test]
    fn room_cue_contains_two_tapered_notes_at_supported_output_rates() {
        let source = chime();
        let note = SOURCE_RATE as usize * 140 / 1000;
        assert_eq!(source[0], 0.0);
        assert!(source[note..source.len() - note]
            .iter()
            .all(|sample| *sample == 0.0));
        assert!(source[..note].iter().any(|sample| sample.abs() > 0.25));
        assert!(source[source.len() - note..]
            .iter()
            .any(|sample| sample.abs() > 0.25));
        for rate in [8_000, 44_100, 48_000, 96_000] {
            let output = prepare(source.clone(), rate, 0.5);
            assert!(output.iter().any(|sample| sample.abs() > 0.1));
            assert!(output.iter().all(|sample| sample.abs() <= 0.14));
            assert!(
                output
                    .len()
                    .abs_diff(source.len() * rate as usize / SOURCE_RATE as usize)
                    <= 4
            );
        }
    }
}
