use super::codec::{PcmFrame, FRAME};

const MIN_GAIN: f32 = 0.35;
const MAX_GAIN: f32 = 4.0;
const TARGET_RMS: f32 = 0.12;
const MIN_FLOOR: f32 = 0.0004;
const MAX_FLOOR: f32 = 0.05;

pub(super) struct AutomaticGain {
    floor: f32,
    previous_level: f32,
    steady_frames: u8,
    voice_level: Option<f32>,
    gain: f32,
}

impl AutomaticGain {
    pub(super) fn new() -> Self {
        Self {
            floor: 0.0015,
            previous_level: 0.0,
            steady_frames: 0,
            voice_level: None,
            gain: 1.0,
        }
    }

    pub(super) fn apply(&mut self, frame: &mut PcmFrame, level: f32) -> f32 {
        let difference = (level - self.previous_level).abs();
        if difference <= (self.previous_level * 0.06).max(0.0003) {
            self.steady_frames = self.steady_frames.saturating_add(1);
        } else {
            self.steady_frames = 0;
        }
        self.previous_level = level;

        let stationary = self.steady_frames >= 20 && level < MAX_FLOOR;
        if level < self.threshold() * 0.7 || stationary {
            let ambient = level.clamp(MIN_FLOOR, MAX_FLOOR);
            self.floor += (ambient - self.floor) * 0.12;
        }

        let threshold = self.threshold();
        let voiced = level > threshold;
        let target_gain = if voiced {
            let voice = self.voice_level.get_or_insert(level);
            let smoothing = if level > *voice { 0.32 } else { 0.12 };
            *voice += (level - *voice) * smoothing;
            (TARGET_RMS / *voice).clamp(MIN_GAIN, MAX_GAIN)
        } else {
            1.0
        };
        if self.steady_frames >= 20 && !voiced {
            self.voice_level = None;
        }

        let peak = frame.iter().map(|sample| sample.abs()).fold(0.0, f32::max);
        let headroom = (0.97 / peak.max(0.001)).clamp(MIN_GAIN, MAX_GAIN);
        let start = self.gain.min(headroom);
        let smoothing = if voiced && target_gain < start {
            0.3
        } else {
            0.05
        };
        self.gain = (start + (target_gain - start) * smoothing).min(headroom);
        let change = (self.gain - start) / FRAME as f32;
        for (index, sample) in frame.iter_mut().enumerate() {
            *sample *= start + change * (index + 1) as f32;
        }

        threshold
    }

    fn threshold(&self) -> f32 {
        (self.floor * 2.4 + 0.0015).clamp(0.0025, 0.125)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::vad;

    fn tone(amplitude: f32) -> PcmFrame {
        std::array::from_fn(|i| (i as f32 * 0.05).sin() * amplitude)
    }

    #[test]
    fn estimates_ambient_threshold_without_sustaining_gain_on_noise_or_silence() {
        let mut gain = AutomaticGain::new();
        for _ in 0..60 {
            assert!(gain.apply(&mut [0.0; FRAME], 0.0) > 0.0);
            assert_eq!(gain.gain, 1.0);
        }
        let original_threshold = gain.threshold();
        for i in 0..180 {
            let mut ambient = tone(0.021 + (i as f32 * 0.05).sin() * 0.0003);
            let level = vad::rms(&ambient);
            gain.apply(&mut ambient, level);
            assert!((MIN_GAIN..=MAX_GAIN).contains(&gain.gain));
        }
        assert!(gain.threshold() > original_threshold * 4.0);
        assert!((gain.gain - 1.0).abs() < 0.01);
    }

    #[test]
    fn smoothly_lifts_speech_and_limits_peak_output() {
        let mut gain = AutomaticGain::new();
        for i in 0..70 {
            let mut speech = tone(if i % 4 < 2 { 0.025 } else { 0.038 });
            let level = vad::rms(&speech);
            let previous_gain = gain.gain;
            assert!(level > gain.apply(&mut speech, level));
            assert!(gain.gain - previous_gain <= 0.16);
            assert!((MIN_GAIN..=MAX_GAIN).contains(&gain.gain));
        }
        assert!(gain.gain > 2.0);
        for _ in 0..12 {
            let mut loud = tone(1.0);
            let level = vad::rms(&loud);
            gain.apply(&mut loud, level);
            assert!(loud.iter().all(|sample| sample.abs() <= 0.971));
            assert!((MIN_GAIN..=MAX_GAIN).contains(&gain.gain));
        }
        assert!(gain.gain < 0.6);
    }
}
