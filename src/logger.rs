//! Console logging for the PID 1 init: one `log` backend every module goes through.
//!
//! Lines look like `[    4.812] beskar7: network: DHCP lease 10.0.0.17/24 on eno1`.
//! The timestamp is `CLOCK_MONOTONIC`, the clock the kernel stamps its own console
//! messages with, so both sort together on a remote console.
//!
//! ## Where lines go
//! Before [`use_active_consoles`] every line goes to stderr. After it, every line
//! is written to each device in `/sys/class/tty/console/active`, so the VGA remote
//! view and the serial console show the same thing. Writing to `/dev/kmsg` instead
//! would hit the kernel's rate limit on userspace writes (`printk.devkmsg=ratelimit`).
//! Consoles are opened non-blocking, so a stuck serial or SOL console drops lines
//! instead of blocking PID 1.
//!
//! ## Secret hygiene (§9)
//! Only records whose target is one of [`ALLOWED_TARGETS`] are written. Records
//! from dependencies (`ureq`, `rustls`) are dropped, since their debug output can
//! describe requests. Callers never log the token, the user-data, the network data
//! or the raw cmdline; URLs go through [`redact_url`] first.

use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;
use std::time::Duration;

use log::{Level, LevelFilter, Log, Metadata, Record};

/// Init, mounts, cmdline and the final outcome of the run.
pub const TARGET_BOOT: &str = "boot";
/// Kernel module loading and the device settle wait.
pub const TARGET_MODULES: &str = "modules";
/// NIC selection, DHCP and static addressing.
pub const TARGET_NETWORK: &str = "network";
/// The hardware probe and the inspection report.
pub const TARGET_INSPECT: &str = "inspect";
/// Target disk selection.
pub const TARGET_DISK: &str = "disk";
/// Callback HTTP requests and their retries.
pub const TARGET_CALLBACK: &str = "callback";
/// The `GET /bootstrap` poll.
pub const TARGET_BOOTSTRAP: &str = "bootstrap";
/// The image fetch and write.
pub const TARGET_IMAGE: &str = "image";
/// The deploy steps after the image write.
pub const TARGET_DEPLOY: &str = "deploy";
/// The ESP and the UEFI boot entry.
pub const TARGET_ESP: &str = "esp";
/// The cleaning run.
pub const TARGET_CLEAN: &str = "clean";

/// The only targets the logger writes; anything else (dependencies) is dropped.
pub const ALLOWED_TARGETS: &[&str] = &[
    TARGET_BOOT,
    TARGET_MODULES,
    TARGET_NETWORK,
    TARGET_INSPECT,
    TARGET_DISK,
    TARGET_CALLBACK,
    TARGET_BOOTSTRAP,
    TARGET_IMAGE,
    TARGET_DEPLOY,
    TARGET_ESP,
    TARGET_CLEAN,
];

const LINE_PREFIX: &str = "beskar7";
const CONSOLE_ACTIVE_PATH: &str = "/sys/class/tty/console/active";
const DEV_DIR: &str = "/dev";
const WARNING_MARKER: &str = "warning: ";
const ERROR_MARKER: &str = "error: ";
const BYTE_UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
const BYTES_PER_UNIT: f64 = 1024.0;

type Sink = Box<dyn Write + Send>;

/// The `log` backend. An empty sink list means stderr.
struct ConsoleLogger {
    sinks: Mutex<Vec<Sink>>,
}

static LOGGER: ConsoleLogger = ConsoleLogger {
    sinks: Mutex::new(Vec::new()),
};

impl Log for ConsoleLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        is_allowed_target(metadata.target()) && metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format_line(
            monotonic_now(),
            record.level(),
            record.target(),
            record.args(),
        );
        let mut sinks = self.sinks.lock().unwrap_or_else(|e| e.into_inner());
        if sinks.is_empty() {
            let _ = std::io::stderr().write_all(line.as_bytes());
            return;
        }
        // A full (EAGAIN) or failing console drops the line; logging never blocks or fails the run.
        for sink in sinks.iter_mut() {
            let _ = sink.write_all(line.as_bytes());
        }
    }

    fn flush(&self) {
        let mut sinks = self.sinks.lock().unwrap_or_else(|e| e.into_inner());
        for sink in sinks.iter_mut() {
            let _ = sink.flush();
        }
    }
}

/// Install the logger at `Info`, writing to stderr. Safe to call more than once.
pub fn init_early() {
    if log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(LevelFilter::Info);
    }
}

/// Turn the `beskar7.debug` lines on or off.
pub fn set_debug(debug: bool) {
    log::set_max_level(if debug {
        LevelFilter::Debug
    } else {
        LevelFilter::Info
    });
}

/// Write to every active console from now on. Needs `/sys` and `/dev` mounted;
/// if no console can be opened the logger stays on stderr.
pub fn use_active_consoles() {
    let Ok(active) = std::fs::read_to_string(CONSOLE_ACTIVE_PATH) else {
        return;
    };
    let mut opened: Vec<Sink> = Vec::new();
    let mut opened_names: Vec<String> = Vec::new();
    for name in parse_active_consoles(&active) {
        let path = format!("{DEV_DIR}/{name}");
        match OpenOptions::new()
            .write(true)
            .custom_flags(nix::libc::O_NOCTTY | nix::libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => {
                opened.push(Box::new(file));
                opened_names.push(name);
            }
            Err(e) => log::warn!(target: TARGET_BOOT, "cannot open console {path}: {e}"),
        }
    }
    if opened.is_empty() {
        return;
    }
    set_sinks(opened);
    log::info!(target: TARGET_BOOT, "logging to consoles {}", opened_names.join(", "));
}

fn set_sinks(sinks: Vec<Sink>) {
    *LOGGER.sinks.lock().unwrap_or_else(|e| e.into_inner()) = sinks;
}

fn is_allowed_target(target: &str) -> bool {
    ALLOWED_TARGETS.contains(&target)
}

/// One console line, newline included.
fn format_line(uptime: Duration, level: Level, target: &str, args: &fmt::Arguments<'_>) -> String {
    let marker = match level {
        Level::Error => ERROR_MARKER,
        Level::Warn => WARNING_MARKER,
        _ => "",
    };
    format!(
        "[{:>5}.{:03}] {LINE_PREFIX}: {target}: {marker}{args}\n",
        uptime.as_secs(),
        uptime.subsec_millis()
    )
}

/// The console names in `/sys/class/tty/console/active`, deduplicated, in order.
/// Names that could escape `/dev` are dropped.
fn parse_active_consoles(content: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for name in content.split_whitespace() {
        let valid = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if valid && !names.iter().any(|n| n == name) {
            names.push(name.to_string());
        }
    }
    names
}

fn monotonic_now() -> Duration {
    use nix::time::{clock_gettime, ClockId};
    clock_gettime(ClockId::CLOCK_MONOTONIC)
        .map(Duration::from)
        .unwrap_or_default()
}

/// `url` without userinfo, query or fragment, which can carry credentials
/// (signed image URLs put their token in the query).
pub fn redact_url(url: &str) -> String {
    let url = url.split(['?', '#']).next().unwrap_or_default();
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(authority_end);
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    format!("{scheme}://{host}{path}")
}

/// A byte count in binary units, e.g. `1.2 GiB`.
pub fn format_bytes(bytes: u64) -> String {
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= BYTES_PER_UNIT && unit < BYTE_UNITS.len() - 1 {
        value /= BYTES_PER_UNIT;
        unit += 1;
    }
    if unit == 0 {
        return format!("{bytes} {}", BYTE_UNITS[0]);
    }
    format!("{value:.1} {}", BYTE_UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// A sink tests can read back.
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Capture {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    /// A console whose output buffer is full, as a non-blocking tty reports it.
    struct Full;

    impl Write for Full {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::WouldBlock.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::WouldBlock.into())
        }
    }

    #[test]
    fn line_has_uptime_prefix_target_and_message() {
        let line = format_line(
            Duration::from_millis(4_812),
            Level::Info,
            TARGET_NETWORK,
            &format_args!("DHCP lease {}/{} on {}", "10.0.0.17", 24, "eno1"),
        );
        assert_eq!(
            line,
            "[    4.812] beskar7: network: DHCP lease 10.0.0.17/24 on eno1\n"
        );
    }

    #[test]
    fn warn_and_error_lines_carry_a_marker() {
        let warn = format_line(Duration::ZERO, Level::Warn, TARGET_ESP, &format_args!("x"));
        let error = format_line(
            Duration::ZERO,
            Level::Error,
            TARGET_BOOT,
            &format_args!("x"),
        );
        let debug = format_line(
            Duration::ZERO,
            Level::Debug,
            TARGET_BOOT,
            &format_args!("x"),
        );
        assert_eq!(warn, "[    0.000] beskar7: esp: warning: x\n");
        assert_eq!(error, "[    0.000] beskar7: boot: error: x\n");
        assert_eq!(debug, "[    0.000] beskar7: boot: x\n");
    }

    #[test]
    fn only_our_targets_are_allowed() {
        for target in ALLOWED_TARGETS {
            assert!(is_allowed_target(target));
        }
        for target in ["ureq", "ureq::unversioned::transport", "rustls::client", ""] {
            assert!(!is_allowed_target(target), "{target} must be dropped");
        }
    }

    #[test]
    fn active_consoles_are_deduplicated_and_sanitised() {
        assert_eq!(parse_active_consoles("tty0 ttyS0\n"), vec!["tty0", "ttyS0"]);
        assert_eq!(parse_active_consoles("ttyS0 ttyS0"), vec!["ttyS0"]);
        assert_eq!(parse_active_consoles("../sda tty0 a/b"), vec!["tty0"]);
        assert!(parse_active_consoles("").is_empty());
    }

    #[test]
    fn redact_url_drops_userinfo_query_and_fragment() {
        assert_eq!(
            redact_url(
                "https://user:pass@images.example:8443/os/disk.img?X-Amz-Signature=abc#frag"
            ),
            "https://images.example:8443/os/disk.img"
        );
        assert_eq!(
            redact_url("http://10.0.0.1/images/os.raw"),
            "http://10.0.0.1/images/os.raw"
        );
        assert_eq!(redact_url("http://host?token=abc"), "http://host");
        assert_eq!(redact_url("not a url?secret"), "not a url");
    }

    #[test]
    fn bytes_are_formatted_in_binary_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(4 * 1024 * 1024 * 1024), "4.0 GiB");
        assert_eq!(format_bytes(1_288_490_189), "1.2 GiB");
    }

    /// The only test that installs the global logger: other tests that log write
    /// into the same capture, so it asserts on containment, not equality.
    #[test]
    fn global_logger_writes_to_every_sink_and_drops_foreign_targets() {
        init_early();
        let (a, b) = (Capture::default(), Capture::default());
        set_sinks(vec![
            Box::new(Full),
            Box::new(a.clone()),
            Box::new(b.clone()),
        ]);

        log::info!(target: TARGET_CALLBACK, "report sent (202)");
        log::info!(target: "ureq::unversioned", "Authorization: Bearer sentinel-token");
        set_debug(false);
        log::debug!(target: TARGET_CALLBACK, "hidden-debug-line");
        set_debug(true);
        log::debug!(target: TARGET_CALLBACK, "shown-debug-line");
        set_debug(false);

        for sink in [&a, &b] {
            let text = sink.text();
            assert!(text.contains("beskar7: callback: report sent (202)\n"));
            assert!(text.contains("shown-debug-line"));
            assert!(!text.contains("sentinel-token"));
            assert!(!text.contains("hidden-debug-line"));
        }
        set_sinks(Vec::new());
    }
}
