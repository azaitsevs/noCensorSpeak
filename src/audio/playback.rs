use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::Thread;

use cpal::traits::{DeviceTrait, StreamTrait};
use cpal::{FromSample, SizedSample, Stream, StreamConfig};
use rtrb::{Producer, RingBuffer};

use super::codec::{PcmFrame, RATE};
use super::device::with_format;
use super::resample::Resampler;
use super::Shared;

pub(super) struct Playback {
    _stream: Stream,
    output: Producer<f32>,
    resampler: Resampler,
    capacity: usize,
    frame_samples: usize,
    pub(super) fault: Arc<AtomicBool>,
    pub(super) callbacks: Arc<AtomicU64>,
}

impl Playback {
    pub(super) fn open(
        device: cpal::Device,
        shared: Arc<Shared>,
        wake: Thread,
        route: u64,
    ) -> Result<Self, String> {
        let config = device
            .default_output_config()
            .map_err(|error| error.to_string())?;
        with_format!(
            config.sample_format(),
            open(device, config.into(), shared, wake, route)
        )
    }

    pub(super) fn ready(&self) -> bool {
        self.capacity - self.output.slots() <= self.frame_samples
    }

    pub(super) fn queue(&mut self, frame: PcmFrame) {
        let output = &mut self.output;
        for sample in frame {
            self.resampler.push(sample, |sample| {
                let _ = output.push(sample);
            });
        }
    }
}

fn open<T>(
    device: cpal::Device,
    config: StreamConfig,
    shared: Arc<Shared>,
    wake: Thread,
    route: u64,
) -> Result<Playback, String>
where
    T: SizedSample + FromSample<f32>,
{
    let rate = config.sample_rate.0;
    let channels = usize::from(config.channels);
    if rate == 0 || channels == 0 {
        return Err("недопустимый формат вывода".to_string());
    }
    let frame_samples = (rate as usize).div_ceil(50) + 1;
    let capacity = frame_samples * 3;
    let (output, mut consumer) = RingBuffer::new(capacity);
    let fault = Arc::new(AtomicBool::new(false));
    let callback_fault = Arc::clone(&fault);
    let callbacks = Arc::new(AtomicU64::new(0));
    let progress = Arc::clone(&callbacks);
    let first_callback = wake.clone();

    let stream = device
        .build_output_stream(
            &config,
            move |output: &mut [T], _| {
                if progress.fetch_add(1, Ordering::Relaxed) == 0 {
                    first_callback.unpark();
                }
                if shared.output_route.load(Ordering::Acquire) != route {
                    output.fill(T::from_sample(0.0));
                    return;
                }
                for channels in output.chunks_mut(channels) {
                    channels.fill(T::from_sample(consumer.pop().unwrap_or(0.0)));
                }
            },
            move |_| {
                callback_fault.store(true, Ordering::Release);
                wake.unpark();
            },
            None,
        )
        .map_err(|error| error.to_string())?;
    stream.play().map_err(|error| error.to_string())?;
    Ok(Playback {
        _stream: stream,
        output,
        resampler: Resampler::new(RATE, rate),
        capacity,
        frame_samples,
        fault,
        callbacks,
    })
}
