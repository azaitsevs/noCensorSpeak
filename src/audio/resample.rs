// Keep the fractional position across callbacks so 44.1 kHz devices do not drift.
pub(super) struct Resampler {
    source: u32,
    target: u32,
    remaining: u64,
    last: Option<f32>,
}

impl Resampler {
    pub(super) fn new(source: u32, target: u32) -> Self {
        Self {
            source,
            target,
            remaining: 0,
            last: None,
        }
    }

    pub(super) fn reset(&mut self) {
        self.remaining = 0;
        self.last = None;
    }

    pub(super) fn push(&mut self, sample: f32, mut emit: impl FnMut(f32)) {
        if self.source == self.target {
            emit(sample);
            return;
        }

        let Some(last) = self.last.replace(sample) else {
            emit(sample);
            self.remaining = u64::from(self.source);
            return;
        };

        let width = u64::from(self.target);
        while self.remaining <= width {
            let fraction = self.remaining as f32 / self.target as f32;
            emit(last + (sample - last) * fraction);
            self.remaining += u64::from(self.source);
        }
        self.remaining -= width;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_both_directions_without_accumulating_rounding_error() {
        for (source, target) in [(44_100, 48_000), (48_000, 44_100), (96_000, 48_000)] {
            let mut resampler = Resampler::new(source, target);
            let mut emitted = 0_u32;
            for _ in 0..source * 2 {
                resampler.push(0.3, |sample| {
                    assert_eq!(sample, 0.3);
                    emitted += 1;
                });
            }
            assert!(emitted.abs_diff(target * 2) <= 1);
        }
    }
}
