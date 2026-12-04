use opus::{Application, Bitrate, Channels, Decoder, Encoder, Signal};

pub(super) const RATE: u32 = 48_000;
pub(super) const FRAME: usize = 960;
// Opus limits each encoded frame to 1275 bytes.
pub(super) const MAX_PACKET: usize = 1275;
pub(super) type PcmFrame = [f32; FRAME];

pub(super) fn encoder() -> Result<Encoder, opus::Error> {
    let mut encoder = Encoder::new(RATE, Channels::Mono, Application::Voip)?;
    encoder.set_bitrate(Bitrate::Bits(24_000))?;
    encoder.set_signal(Signal::Voice)?;
    encoder.set_vbr(true)?;
    encoder.set_dtx(true)?;
    Ok(encoder)
}

pub(super) fn tune(encoder: &mut Encoder, bitrate: u32, loss: f32) -> Result<(), opus::Error> {
    let reduced_rate = bitrate as f32 * (1.0 - loss.min(0.25) * 2.0);
    encoder.set_bitrate(Bitrate::Bits((reduced_rate as i32).clamp(16_000, 32_000)))?;
    encoder.set_packet_loss_perc((loss * 100.0).round().clamp(0.0, 30.0) as i32)?;
    encoder.set_inband_fec(loss >= 0.02)
}

pub(super) fn decoder() -> Result<Decoder, opus::Error> {
    Decoder::new(RATE, Channels::Mono)
}
