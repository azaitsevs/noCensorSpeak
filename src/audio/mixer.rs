use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use super::codec::{self, PcmFrame, FRAME};
use super::jitter::{Jitter, FRAME_TIME};

const MAX_REMOTE: usize = 7;
const MAX_PREVIEW: usize = 2;

pub(super) struct Incoming {
    pub(super) id: u64,
    pub(super) seq: u32,
    pub(super) data: Vec<u8>,
    pub(super) arrival: Instant,
}

struct Peer {
    decoder: opus::Decoder,
    jitter: Jitter,
}

pub(super) struct Mixer {
    pub(super) cues: super::cues::Player,
    peers: HashMap<u64, Peer>,
    preview: VecDeque<PcmFrame>,
    next_mix: Option<Instant>,
}

impl Mixer {
    pub(super) fn new() -> Self {
        Self {
            cues: Default::default(),
            peers: HashMap::with_capacity(MAX_REMOTE),
            preview: VecDeque::with_capacity(MAX_PREVIEW),
            next_mix: None,
        }
    }

    pub(super) fn reset(&mut self) {
        self.cues = Default::default();
        self.peers.clear();
        self.preview.clear();
        self.next_mix = None;
    }

    pub(super) fn clear_peer(&mut self, id: u64) {
        self.peers.remove(&id);
    }

    pub(super) fn clear_preview(&mut self) {
        self.preview.clear();
    }

    pub(super) fn receive(&mut self, packet: Incoming) {
        if !self.peers.contains_key(&packet.id) {
            if self.peers.len() >= MAX_REMOTE {
                return;
            }
            let Ok(decoder) = codec::decoder() else {
                return;
            };
            self.peers.insert(
                packet.id,
                Peer {
                    decoder,
                    jitter: Jitter::new(),
                },
            );
        }
        let Some(peer) = self.peers.get_mut(&packet.id) else {
            return;
        };
        if matches!(peer.decoder.get_nb_samples(&packet.data), Ok(FRAME)) {
            peer.jitter.push(packet.seq, packet.data, packet.arrival);
        }
    }

    pub(super) fn preview(&mut self, pcm: PcmFrame) {
        if self.preview.len() == MAX_PREVIEW {
            self.preview.pop_front();
        }
        self.preview.push_back(pcm);
    }

    pub(super) fn deadline(&self, now: Instant) -> Option<Instant> {
        let first_peer = self
            .peers
            .values()
            .filter_map(|peer| peer.jitter.deadline(now))
            .min();
        let due = if self.preview.is_empty() && !self.cues.active() {
            first_peer?
        } else {
            now
        };
        Some(due.max(self.next_mix.unwrap_or(due)))
    }

    pub(super) fn mix(
        &mut self,
        now: Instant,
        output_gain: f32,
        peer_gains: &HashMap<u64, f32>,
    ) -> PcmFrame {
        // Allow a little scheduling slack without accumulating timing drift.
        let base = self
            .next_mix
            .filter(|previous| now.saturating_duration_since(*previous) < FRAME_TIME / 2)
            .unwrap_or(now);
        self.next_mix = Some(base + FRAME_TIME);

        let mut mixed = self.preview.pop_front().unwrap_or([0.0; FRAME]);
        let mut decoded = [0.0; FRAME];
        for (id, peer) in &mut self.peers {
            if peer.jitter.decode(now, &mut peer.decoder, &mut decoded) {
                let gain = *peer_gains.get(id).unwrap_or(&1.0);
                for (output, sample) in mixed.iter_mut().zip(decoded) {
                    *output += sample * gain;
                }
            }
        }
        self.cues.blend(&mut mixed);
        for output in &mut mixed {
            *output = (*output * output_gain).clamp(-1.0, 1.0);
        }
        mixed
    }

    pub(super) fn loss(&self, now: Instant) -> f32 {
        self.peers
            .values()
            .map(|peer| peer.jitter.loss(now))
            .fold(0.0, f32::max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::codec::MAX_PACKET;

    #[test]
    fn fourfold_gain_is_local_and_clamped_at_the_output() {
        let mut encoder = codec::encoder().unwrap();
        let tone: PcmFrame = std::array::from_fn(|i| (i as f32 * 0.04).sin() * 0.65);
        let mut packet = [0; MAX_PACKET];
        let size = encoder.encode_float(&tone, &mut packet).unwrap();
        let mut base = [0.0; FRAME];
        codec::decoder()
            .unwrap()
            .decode_float(&packet[..size], &mut base, false)
            .unwrap();
        let now = Instant::now();
        let mut mixer = Mixer::new();
        mixer.receive(Incoming {
            id: 17,
            seq: 1,
            data: packet[..size].to_vec(),
            arrival: now,
        });
        let gain = super::super::MAX_PEER_PERCENT as f32 / 100.;
        assert_eq!(gain, 4.);
        let mixed = mixer.mix(now + FRAME_TIME * 2, 1., &HashMap::from([(17, gain)]));
        assert!(mixed.iter().any(|x| x.abs() == 1.));
        for (out, sample) in mixed.into_iter().zip(base) {
            assert!((out - (sample * 4.).clamp(-1., 1.)).abs() < 1e-6);
        }
    }

    #[test]
    fn applies_peer_gain_and_master_gain_to_decoded_audio() {
        let mut encoder = codec::encoder().unwrap();
        let tone: PcmFrame = std::array::from_fn(|i| (i as f32 * 0.04).sin() * 0.3);
        let mut buffer = [0; MAX_PACKET];
        let size = encoder.encode_float(&tone, &mut buffer).unwrap();
        let opus = &buffer[..size];
        let mut baseline = [0.0; FRAME];
        codec::decoder()
            .unwrap()
            .decode_float(opus, &mut baseline, false)
            .unwrap();
        assert!(baseline.iter().any(|sample| sample.abs() > 0.05));

        let mut mixer = Mixer::new();
        let now = Instant::now();
        for id in [7, 11] {
            mixer.receive(Incoming {
                id,
                seq: 1,
                data: opus.to_vec(),
                arrival: now,
            });
        }
        let playout = now + FRAME_TIME * 2;
        mixer.preview([0.1; FRAME]);
        let mixed = mixer.mix(playout, 0.5, &HashMap::from([(7, 0.0), (11, 0.25)]));
        for (actual, remote) in mixed.into_iter().zip(baseline) {
            let expected = (0.1 + remote * 0.25) * 0.5;
            assert!((actual - expected).abs() < 1e-6);
        }
        assert!(mixer.deadline(playout + FRAME_TIME).is_none());
    }
}
