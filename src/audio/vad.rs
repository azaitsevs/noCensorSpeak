use std::collections::VecDeque;

use super::codec::{PcmFrame, FRAME};

const PRE_ROLL: usize = 2;
const HANGOVER: u8 = 9;

pub(super) fn rms(frame: &PcmFrame) -> f32 {
    (frame.iter().map(|sample| sample * sample).sum::<f32>() / FRAME as f32).sqrt()
}

pub(super) fn level(rms: f32) -> f32 {
    // A logarithmic meter and threshold cover quiet microphones without losing headroom.
    ((20.0 * rms.max(0.001).log10() + 60.0) / 60.0).clamp(0.0, 1.0)
}

pub(super) struct VoiceGate {
    buffered: VecDeque<PcmFrame>,
    remaining: u8,
}

impl VoiceGate {
    pub(super) fn new() -> Self {
        Self {
            buffered: VecDeque::with_capacity(PRE_ROLL),
            remaining: 0,
        }
    }

    pub(super) fn reset(&mut self) {
        self.buffered.clear();
        self.remaining = 0;
    }

    pub(super) fn process(
        &mut self,
        frame: PcmFrame,
        signal: f32,
        threshold: f32,
        mut transmit: impl FnMut(&PcmFrame),
    ) {
        let threshold = if self.remaining > 0 {
            threshold * 0.85
        } else {
            threshold
        };
        if signal > threshold {
            while let Some(previous) = self.buffered.pop_front() {
                transmit(&previous);
            }
            self.remaining = HANGOVER;
            transmit(&frame);
        } else if self.remaining > 0 {
            self.remaining -= 1;
            transmit(&frame);
        } else {
            if self.buffered.len() == PRE_ROLL {
                self.buffered.pop_front();
            }
            self.buffered.push_back(frame);
        }
    }
}

pub(super) struct NoiseGate {
    floor: f32,
    gain: f32,
}

impl NoiseGate {
    pub(super) fn new() -> Self {
        Self {
            floor: 0.004,
            gain: 1.0,
        }
    }

    pub(super) fn apply(&mut self, frame: &mut PcmFrame, signal: f32) {
        // A low-cost downward expander tracks stationary noise during quiet periods.
        if signal <= self.floor * 2.5 {
            self.floor += (signal.clamp(0.001, 0.03) - self.floor) * 0.08;
        }
        let target = ((signal - self.floor) / (self.floor * 1.5)).clamp(0.12, 1.0);
        let smoothing = if target > self.gain { 1.0 } else { 0.35 };
        let step = (target - self.gain) * smoothing / FRAME as f32;
        for sample in frame {
            self.gain += step;
            *sample *= self.gain;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holds_quiet_lead_in_without_transmitting_idle_silence() {
        let mut gate = VoiceGate::new();
        let mut transmitted = Vec::new();
        for sample in [0.001, 0.002, 0.003] {
            gate.process([sample; FRAME], level(sample), 0.35, |pcm| {
                transmitted.push(pcm[0])
            });
        }
        assert!(transmitted.is_empty());
        gate.process([0.1; FRAME], level(0.1), 0.35, |pcm| {
            transmitted.push(pcm[0])
        });
        assert_eq!(transmitted, vec![0.002, 0.003, 0.1]);

        for _ in 0..=HANGOVER {
            gate.process([0.0; FRAME], 0.0, 0.35, |pcm| transmitted.push(pcm[0]));
        }
        assert_eq!(transmitted.len(), 3 + usize::from(HANGOVER));
    }
}
