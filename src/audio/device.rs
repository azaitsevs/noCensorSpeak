use std::collections::HashSet;
use std::time::{Duration, Instant};

use cpal::traits::{DeviceTrait, HostTrait};
use cpal::{Device, Host, SampleFormat, SupportedStreamConfig};

pub(super) const DEFAULT_DEVICE: &str = "default";
const PROBE_INTERVAL: Duration = Duration::from_secs(1);
const STALL_TIMEOUT: Duration = Duration::from_secs(4);

macro_rules! with_format {
    ($format:expr, $open:ident($($arg:expr),+ $(,)?)) => {
        match $format {
            cpal::SampleFormat::F32 => $open::<f32>($($arg),+),
            cpal::SampleFormat::F64 => $open::<f64>($($arg),+),
            cpal::SampleFormat::I8 => $open::<i8>($($arg),+),
            cpal::SampleFormat::I16 => $open::<i16>($($arg),+),
            cpal::SampleFormat::I32 => $open::<i32>($($arg),+),
            cpal::SampleFormat::I64 => $open::<i64>($($arg),+),
            cpal::SampleFormat::U8 => $open::<u8>($($arg),+),
            cpal::SampleFormat::U16 => $open::<u16>($($arg),+),
            cpal::SampleFormat::U32 => $open::<u32>($($arg),+),
            cpal::SampleFormat::U64 => $open::<u64>($($arg),+),
            format => Err(format!("Неподдерживаемый аудиоформат: {format}")),
        }
    };
}

pub(super) use with_format;

fn audio_host() -> Option<Host> {
    #[cfg(windows)]
    if !wasapi_apartment::ready() {
        return None;
    }
    Some(cpal::default_host())
}

#[cfg(windows)]
mod wasapi_apartment {
    use std::{ptr, sync::OnceLock};
    use windows_sys::Win32::System::Com::{
        CoIncrementMTAUsage, CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED,
    };

    struct Worker(bool);
    impl Drop for Worker {
        fn drop(&mut self) {
            if self.0 {
                // Balance this worker's successful CoInitializeEx on the same thread.
                unsafe { CoUninitialize() };
            }
        }
    }
    thread_local! {
        static WORKER: Worker = Worker(unsafe {
            CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32) >= 0
        });
    }
    pub(super) fn ready() -> bool {
        // CPAL 0.15 caches its WASAPI enumerator for the lifetime of the process.
        // All our audio workers join the same MTA, including the first to call CPAL.
        // Match the static enumerator's lifetime even when no audio worker is alive.
        static PROCESS_MTA: OnceLock<bool> = OnceLock::new();
        WORKER.with(|worker| {
            worker.0
                && *PROCESS_MTA.get_or_init(|| unsafe {
                    let mut cookie = ptr::null_mut();
                    CoIncrementMTAUsage(&mut cookie) >= 0
                })
        })
    }
}

pub(super) fn automatic(input: bool) -> (String, bool) {
    let Some(host) = audio_host() else {
        return (DEFAULT_DEVICE.to_string(), false);
    };
    let default = if input {
        host.default_input_device()
    } else {
        host.default_output_device()
    };
    let default_usable = default.as_ref().is_some_and(|device| usable(device, input));
    choose_device(default_usable, || {
        enumerate(&host, input)
            .into_iter()
            .find_map(|(name, device)| usable(&device, input).then_some(name))
    })
}

fn choose_device(
    default_usable: bool,
    fallback: impl FnOnce() -> Option<String>,
) -> (String, bool) {
    if default_usable {
        (DEFAULT_DEVICE.to_string(), true)
    } else if let Some(chosen) = fallback() {
        (chosen, true)
    } else {
        (DEFAULT_DEVICE.to_string(), false)
    }
}

fn usable(device: &Device, input: bool) -> bool {
    let config = if input {
        device.default_input_config()
    } else {
        device.default_output_config()
    };
    config.as_ref().is_ok_and(supported)
}

fn supported(config: &SupportedStreamConfig) -> bool {
    config.channels() > 0
        && config.sample_rate().0 >= 1_000
        && matches!(
            config.sample_format(),
            SampleFormat::F32
                | SampleFormat::F64
                | SampleFormat::I8
                | SampleFormat::I16
                | SampleFormat::I32
                | SampleFormat::I64
                | SampleFormat::U8
                | SampleFormat::U16
                | SampleFormat::U32
                | SampleFormat::U64
        )
}

pub(super) fn names(input: bool) -> Vec<String> {
    let Some(host) = audio_host() else {
        return vec![DEFAULT_DEVICE.to_string()];
    };
    let mut names: Vec<_> = enumerate(&host, input)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    names.sort_unstable();
    names.insert(0, DEFAULT_DEVICE.to_string());
    names
}

pub(super) fn select(name: &str, input: bool) -> Result<Device, String> {
    select_device(name, input, None)
}

fn select_device(name: &str, input: bool, known: Option<&Device>) -> Result<Device, String> {
    let device = audio_host().and_then(|host| {
        if name == DEFAULT_DEVICE {
            if input {
                host.default_input_device()
            } else {
                host.default_output_device()
            }
        } else if let Some(known) = known {
            // The endpoint was resolved in this direction when the user chose it.
            // Comparing IDs needs neither names nor probes of other devices' formats.
            host.devices()
                .ok()
                .and_then(|mut devices| devices.find(|device| same_device(known, device)))
        } else {
            enumerate(&host, input)
                .into_iter()
                .find_map(|(label, device)| (label == name).then_some(device))
        }
    });
    device.ok_or_else(|| {
        if name == DEFAULT_DEVICE {
            "устройство по умолчанию недоступно".to_string()
        } else {
            format!("устройство «{name}» недоступно")
        }
    })
}

#[cfg(windows)]
fn same_device(left: &Device, right: &Device) -> bool {
    use cpal::platform::DeviceInner;
    #[allow(unreachable_patterns)]
    match (left.as_inner(), right.as_inner()) {
        (DeviceInner::Wasapi(left), DeviceInner::Wasapi(right)) => left == right,
        _ => false,
    }
}

#[cfg(not(windows))]
fn same_device(left: &Device, right: &Device) -> bool {
    left.name()
        .ok()
        .zip(right.name().ok())
        .is_some_and(|(left, right)| left == right)
}

#[derive(Default)]
pub(super) struct Route {
    // Keep the identity of a manually selected Windows endpoint across unplugging.
    // Duplicate names can be renumbered during a change in the device list.
    selected: Option<Device>,
    probe_at: Option<Instant>,
    progress: Progress,
}

impl Route {
    pub(super) fn clear_selection(&mut self) {
        self.selected = None;
    }

    pub(super) fn stop(&mut self) {
        self.probe_at = None;
    }

    pub(super) fn probe_at(&self) -> Option<Instant> {
        self.probe_at
    }

    pub(super) fn select(&mut self, name: &str, input: bool) -> Result<Device, String> {
        let known = self.selected.as_ref().filter(|_| cfg!(windows));
        let device = select_device(name, input, known)?;
        self.selected = Some(device.clone());
        Ok(device)
    }

    pub(super) fn opened(&mut self, now: Instant) {
        self.probe_at = Some(now + PROBE_INTERVAL);
        self.progress = Progress::default();
    }

    pub(super) fn needs_reopen(
        &mut self,
        name: &str,
        input: bool,
        now: Instant,
        callbacks: u64,
    ) -> bool {
        if self.probe_at.is_none_or(|at| now < at) {
            return false;
        }
        self.probe_at = Some(now + PROBE_INTERVAL);
        if self.progress.stalled(now, callbacks) {
            return true;
        }
        let known = self.selected.as_ref().filter(|_| cfg!(windows));
        match select_device(name, input, known) {
            Ok(found) => self
                .selected
                .as_ref()
                .is_none_or(|known| !same_device(known, &found)),
            Err(_) => true,
        }
    }
}

#[derive(Default)]
struct Progress(Option<(u64, Instant)>);

impl Progress {
    fn stalled(&mut self, now: Instant, callbacks: u64) -> bool {
        if let Some((previous, at)) = self.0 {
            if callbacks == previous {
                return now.duration_since(at) >= STALL_TIMEOUT;
            }
        }
        self.0 = Some((callbacks, now));
        false
    }
}

fn enumerate(host: &Host, input: bool) -> Vec<(String, Device)> {
    // CPAL 0.15 identifies devices by name. Distinguish duplicate names in the selector.
    let mut labels = HashSet::from([DEFAULT_DEVICE.to_string()]);
    let devices: Vec<_> = if input {
        host.input_devices()
            .map(|devices| devices.collect())
            .unwrap_or_default()
    } else {
        host.output_devices()
            .map(|devices| devices.collect())
            .unwrap_or_default()
    };
    devices
        .into_iter()
        .filter_map(|device| {
            let name = device.name().ok()?;
            let mut label = name.clone();
            let mut ordinal = 2;
            while !labels.insert(label.clone()) {
                label = format!("{name} ({ordinal})");
                ordinal += 1;
            }
            Some((label, device))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cpal::{SampleRate, SupportedBufferSize};

    #[cfg(windows)]
    #[test]
    fn wasapi_devices_remain_queryable_after_the_discovery_thread_exits() {
        for input in [true, false, true] {
            std::thread::spawn(move || {
                let host = audio_host().expect("audio worker joined the MTA");
                assert!(host.devices().is_ok());
                let _ = automatic(input);
            })
            .join()
            .unwrap();
        }
    }

    #[test]
    fn automatic_selection_keeps_system_default_when_usable() {
        assert_eq!(
            choose_device(true, || panic!("fallback should not be enumerated")),
            ("default".into(), true)
        );
        assert_eq!(
            choose_device(false, || Some("Headset".into())),
            ("Headset".into(), true)
        );
        assert_eq!(choose_device(false, || None), ("default".into(), false));
    }

    #[test]
    fn automatic_selection_checks_native_stream_configuration() {
        let format = |channels, rate| {
            SupportedStreamConfig::new(
                channels,
                SampleRate(rate),
                SupportedBufferSize::Unknown,
                SampleFormat::F32,
            )
        };
        assert!(supported(&format(2, 44_100)));
        assert!(!supported(&format(0, 48_000)));
        assert!(!supported(&format(1, 0)));
    }

    #[test]
    fn stalled_stream_is_detected_without_a_backend_error_callback() {
        let now = Instant::now();
        let mut progress = Progress::default();
        assert!(!progress.stalled(now, 0));
        assert!(!progress.stalled(now + PROBE_INTERVAL, 50));
        assert!(!progress.stalled(now + STALL_TIMEOUT, 50));
        assert!(progress.stalled(now + PROBE_INTERVAL + STALL_TIMEOUT, 50));
        assert!(!progress.stalled(now + PROBE_INTERVAL + STALL_TIMEOUT, 51));
    }
}
