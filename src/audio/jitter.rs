use std::time::{Duration, Instant};

use super::codec::PcmFrame;

pub(super) const FRAME_TIME: Duration = Duration::from_millis(20);
const WINDOW: i32 = 12;
const CONCEAL_LIMIT: i32 = 3;

pub(super) struct Jitter {
    packets: Vec<(u32, Vec<u8>)>,
    sequence: Option<u32>,
    start_at: Option<Instant>,
    played: bool,
    reset_decoder: bool,
    recent: Option<(u32, Instant)>,
    jitter_ms: f32,
    loss: f32,
}

impl Jitter {
    pub(super) fn new() -> Self {
        Self {
            packets: Vec::with_capacity(WINDOW as usize),
            sequence: None,
            start_at: None,
            played: false,
            reset_decoder: false,
            recent: None,
            jitter_ms: 0.0,
            loss: 0.0,
        }
    }

    pub(super) fn push(&mut self, sequence: u32, packet: Vec<u8>, arrival: Instant) {
        let expected = *self.sequence.get_or_insert(sequence);
        let distance = sequence.wrapping_sub(expected) as i32;
        if distance < 0 {
            if self.played || distance <= -WINDOW || self.packets.len() >= WINDOW as usize {
                return;
            }
            self.sequence = Some(sequence);
        }
        if self.packets.iter().any(|(seq, _)| *seq == sequence) {
            return;
        }

        self.measure_jitter(sequence, arrival);
        if distance >= WINDOW || self.packets.len() >= WINDOW as usize {
            // After a stall or a large gap, restart from the latest packet.
            self.packets.clear();
            self.sequence = Some(sequence);
            self.start_at = None;
            self.reset_decoder = self.played;
        }
        if self.packets.is_empty() && self.start_at.is_none() {
            let extra = (self.jitter_ms / 8.0).round().clamp(0.0, 4.0) as u32;
            self.start_at = Some(arrival + FRAME_TIME * (2 + extra));
        }
        self.packets.push((sequence, packet));
    }

    fn measure_jitter(&mut self, sequence: u32, arrival: Instant) {
        if let Some((last, time)) = self.recent {
            let frames = sequence.wrapping_sub(last) as i32;
            if frames <= 0 {
                return;
            }
            let elapsed = arrival.saturating_duration_since(time).as_secs_f32() * 1000.0;
            if frames < WINDOW && elapsed < 160.0 {
                let variation = (elapsed - frames as f32 * 20.0).abs();
                self.jitter_ms += (variation - self.jitter_ms) / 16.0;
            }
        }
        self.recent = Some((sequence, arrival));
    }

    pub(super) fn deadline(&self, now: Instant) -> Option<Instant> {
        (!self.packets.is_empty()).then_some(self.start_at.unwrap_or(now))
    }

    pub(super) fn loss(&self, now: Instant) -> f32 {
        match self.recent {
            Some((_, time)) if now.saturating_duration_since(time) < Duration::from_secs(2) => {
                self.loss
            }
            _ => 0.0,
        }
    }

    pub(super) fn decode(
        &mut self,
        now: Instant,
        decoder: &mut opus::Decoder,
        output: &mut PcmFrame,
    ) -> bool {
        if self.packets.is_empty() || self.start_at.is_some_and(|start| now < start) {
            return false;
        }
        self.start_at = None;
        let Some(mut sequence) = self.sequence else {
            return false;
        };
        let Some(nearest) = self
            .packets
            .iter()
            .map(|(seq, _)| seq.wrapping_sub(sequence) as i32)
            .min()
        else {
            return false;
        };
        if nearest > CONCEAL_LIMIT {
            sequence = sequence.wrapping_add(nearest as u32);
            self.loss += (1.0 - self.loss) * 0.15;
            self.reset_decoder = true;
        }
        if self.reset_decoder {
            let _ = decoder.reset_state();
            self.reset_decoder = false;
        }
        self.sequence = Some(sequence.wrapping_add(1));
        self.played = true;

        if let Some(index) = self.packets.iter().position(|(seq, _)| *seq == sequence) {
            let (_, packet) = self.packets.swap_remove(index);
            if decoder.decode_float(&packet, output, false).is_ok() {
                self.loss *= 0.96;
                return true;
            }
        }

        // Wait for evidence of a gap. Incrementing the sequence through VAD silence would
        // discard the first valid packets when the remote speaker resumes.
        self.loss += (1.0 - self.loss) * 0.08;
        if let Some((_, next)) = self
            .packets
            .iter()
            .find(|(seq, _)| *seq == sequence.wrapping_add(1))
        {
            if decoder.decode_float(next, output, true).is_ok() {
                return true;
            }
        }
        decoder.decode_float(&[], output, false).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::codec::{self, FRAME, MAX_PACKET};

    fn packets(count: usize) -> Vec<Vec<u8>> {
        let mut encoder = codec::encoder().unwrap();
        (0..count)
            .map(|frame| {
                let tone: PcmFrame =
                    std::array::from_fn(|i| ((i + frame * FRAME) as f32 * 0.05).sin() * 0.3);
                let mut buffer = [0; MAX_PACKET];
                let size = encoder.encode_float(&tone, &mut buffer).unwrap();
                buffer[..size].to_vec()
            })
            .collect()
    }

    #[test]
    fn reorders_across_wrap_and_preserves_sequence_across_silence() {
        let mut jitter = Jitter::new();
        let mut decoder = codec::decoder().unwrap();
        let mut output = [0.0; FRAME];
        let packets = packets(4);
        let start = Instant::now();
        jitter.push(u32::MAX, packets[1].clone(), start);
        jitter.push(u32::MAX - 1, packets[0].clone(), start + FRAME_TIME / 2);
        jitter.push(u32::MAX, packets[1].clone(), start + FRAME_TIME / 2);
        jitter.push(0, packets[2].clone(), start + FRAME_TIME);
        assert!(!jitter.decode(start + FRAME_TIME, &mut decoder, &mut output));
        for frame in 2..5 {
            assert!(jitter.decode(start + FRAME_TIME * frame, &mut decoder, &mut output));
        }
        assert!(output.iter().any(|sample| sample.abs() > 0.05));
        assert!(!jitter.decode(start + FRAME_TIME * 5, &mut decoder, &mut output));
        assert_eq!(jitter.sequence, Some(1));

        let later = start + Duration::from_secs(2);
        jitter.push(0, packets[2].clone(), later);
        assert!(jitter.deadline(later).is_none());
        jitter.push(1, packets[3].clone(), later);
        assert!(jitter.decode(later + FRAME_TIME * 2, &mut decoder, &mut output));
        assert_eq!(jitter.sequence, Some(2));
    }

    #[test]
    fn conceals_only_confirmed_missing_frames() {
        let mut jitter = Jitter::new();
        let mut decoder = codec::decoder().unwrap();
        let mut output = [0.0; FRAME];
        let packets = packets(3);
        let start = Instant::now();
        jitter.push(12, packets[0].clone(), start);
        jitter.push(14, packets[2].clone(), start + FRAME_TIME * 2);
        assert!(jitter.decode(start + FRAME_TIME * 2, &mut decoder, &mut output));
        assert!(jitter.decode(start + FRAME_TIME * 3, &mut decoder, &mut output));
        assert!(jitter.loss(start + FRAME_TIME * 3) > 0.0);
        assert!(jitter.decode(start + FRAME_TIME * 4, &mut decoder, &mut output));
        assert!(!jitter.decode(start + FRAME_TIME * 5, &mut decoder, &mut output));
        assert_eq!(jitter.sequence, Some(15));
    }
}
