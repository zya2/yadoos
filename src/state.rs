//! Shared runtime state: version, network identity, persistence
//! flag and the in-memory log ring shown in the GUI / web GUI.

use std::sync::{Mutex, OnceLock};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct Shared {
    pub ip: Mutex<Option<String>>,
    pub iface: Mutex<Option<String>>,
    pub mac: Mutex<Option<String>>,
    pub persistence_data: Mutex<bool>,
    pub live_mode: Mutex<bool>,
    pub log: Mutex<Vec<String>>,
    pub booted_unix: i64,
}

pub fn shared() -> &'static Shared {
    static SHARED: OnceLock<Shared> = OnceLock::new();
    SHARED.get_or_init(|| Shared {
        ip: Mutex::new(None),
        iface: Mutex::new(None),
        mac: Mutex::new(None),
        persistence_data: Mutex::new(false),
        live_mode: Mutex::new(false),
        log: Mutex::new(Vec::new()),
        booted_unix: unix_now(),
    })
}

pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn log_line(msg: impl Into<String>) {
    let msg = msg.into();
    println!("{msg}");
    let mut log = shared().log.lock().unwrap();
    log.push(format!("[{}] {}", fmt_jst(unix_now()), msg));
    if log.len() > 200 {
        let excess = log.len() - 200;
        log.drain(0..excess);
    }
}

/// Format a unix timestamp as JST (UTC+9) "YYYY-MM-DD HH:MM:SS".
/// The host clock comes from the RTC; YadoOS v0.1 does not discipline
/// it (TokiOS on the same LAN does that job).
pub fn fmt_jst(unix: i64) -> String {
    let t = unix + 9 * 3600;
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    // Civil-from-days algorithm (Howard Hinnant).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

pub fn fmt_uptime(secs: i64) -> String {
    let secs = secs.max(0);
    let (d, h, m, s) = (
        secs / 86400,
        (secs % 86400) / 3600,
        (secs % 3600) / 60,
        secs % 60,
    );
    if d > 0 {
        format!("{d}日 {h:02}:{m:02}:{s:02}")
    } else {
        format!("{h:02}:{m:02}:{s:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jst_format() {
        // 2026-12-16 23:36:00 JST = 2026-12-16 14:36:00 UTC
        assert_eq!(fmt_jst(1797431760), "2026-12-16 23:36:00");
        assert_eq!(fmt_jst(0), "1970-01-01 09:00:00");
    }

    #[test]
    fn uptime_format() {
        assert_eq!(fmt_uptime(61), "00:01:01");
        assert_eq!(fmt_uptime(90061), "1日 01:01:01");
    }
}
