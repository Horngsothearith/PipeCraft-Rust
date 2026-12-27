//! Lightweight host telemetry (CPU %, RAM, Linux 1m loadavg, core count).
//! All wire values are integers because the control API rejects JSON floats.
use serde::Serialize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_RAM_MB: u64 = 16_777_216;
const MAX_CORES: u32 = 4096;
const MAX_LOAD_X100: u32 = 1_000_000;
const INITIAL_SAMPLE_DELAY: Duration = Duration::from_millis(80);
const MIN_REFRESH_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct HostMetrics {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_pct_x10: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ram_used_mb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ram_total_mb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_1m_x100: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_cores: Option<u32>,
}

impl HostMetrics {
    pub fn is_empty(&self) -> bool {
        self.cpu_pct_x10.is_none()
            && self.ram_used_mb.is_none()
            && self.ram_total_mb.is_none()
            && self.load_1m_x100.is_none()
            && self.cpu_cores.is_none()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CpuTimes {
    idle: u64,
    total: u64,
}

fn cpu_percent_x10(prev: CpuTimes, curr: CpuTimes) -> Option<u32> {
    if curr.total <= prev.total {
        return None;
    }
    let dt = curr.total - prev.total;
    let di = curr.idle.saturating_sub(prev.idle).min(dt);
    let busy = dt - di;
    let pct = (((busy as u128 * 1000) + (dt as u128 / 2)) / dt as u128) as u32;
    Some(pct.min(1000))
}

#[allow(dead_code)]
fn parse_proc_stat_cpu(content: &str) -> Option<CpuTimes> {
    let line = content.lines().find(|l| l.starts_with("cpu "))?;
    let mut vals = Vec::with_capacity(8);
    for token in line.split_whitespace().skip(1).take(8) {
        vals.push(token.parse::<u64>().ok()?);
    }
    if vals.len() < 4 {
        return None;
    }
    let idle = vals[3].saturating_add(vals.get(4).copied().unwrap_or(0));
    let total = vals.iter().copied().fold(0u64, u64::saturating_add);
    Some(CpuTimes { idle, total })
}

#[allow(dead_code)]
fn parse_proc_meminfo(content: &str) -> Option<(u64, u64)> {
    let mut total_kb = None;
    let mut avail_kb = None;
    let mut free_kb = None;
    let mut buffers_kb = None;
    let mut cached_kb = None;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let key = parts.next()?;
        let val = match parts.next().and_then(|v| v.parse::<u64>().ok()) {
            Some(v) => v,
            None => continue,
        };
        match key {
            "MemTotal:" => total_kb = Some(val),
            "MemAvailable:" => avail_kb = Some(val),
            "MemFree:" => free_kb = Some(val),
            "Buffers:" => buffers_kb = Some(val),
            "Cached:" => cached_kb = Some(val),
            _ => (),
        }
    }
    let total = total_kb?.saturating_mul(1024);
    if total == 0 {
        return None;
    }
    let avail = avail_kb
        .or_else(|| {
            Some(
                free_kb?
                    .saturating_add(buffers_kb.unwrap_or(0))
                    .saturating_add(cached_kb.unwrap_or(0)),
            )
        })?
        .saturating_mul(1024)
        .min(total);
    Some((total - avail, total))
}

#[allow(dead_code)]
fn parse_cgroup_stat_field(stat_str: Option<&str>, field: &str) -> u64 {
    let Some(text) = stat_str else {
        return 0;
    };
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some(field) {
            if let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) {
                return val;
            }
        }
    }
    0
}

#[allow(dead_code)]
fn parse_cgroup_v2_memory(
    max_str: &str,
    current_str: &str,
    stat_str: Option<&str>,
    host_total: u64,
) -> Option<(u64, u64)> {
    let max_trimmed = max_str.trim();
    if max_trimmed == "max" {
        return None;
    }
    let limit = max_trimmed.parse::<u64>().ok()?;
    if limit == 0 || limit >= host_total {
        return None;
    }
    let current = current_str.trim().parse::<u64>().ok()?;
    let inactive_file = parse_cgroup_stat_field(stat_str, "inactive_file");
    let used = current.saturating_sub(inactive_file).min(limit);
    Some((used, limit))
}

#[allow(dead_code)]
fn parse_cgroup_v1_memory(
    limit_str: &str,
    usage_str: &str,
    stat_str: Option<&str>,
    host_total: u64,
) -> Option<(u64, u64)> {
    let limit = limit_str.trim().parse::<u64>().ok()?;
    if limit == 0 || limit >= host_total || limit >= (1u64 << 60) {
        return None;
    }
    let usage = usage_str.trim().parse::<u64>().ok()?;
    let inactive_file = parse_cgroup_stat_field(stat_str, "total_inactive_file");
    let used = usage.saturating_sub(inactive_file).min(limit);
    Some((used, limit))
}

#[allow(dead_code)]
fn parse_proc_loadavg(content: &str) -> Option<u32> {
    let first = content.split_whitespace().next()?;
    let v = first.parse::<f64>().ok()?;
    if !v.is_finite() || v < 0.0 {
        return None;
    }
    Some(((v * 100.0).round() as u64).min(MAX_LOAD_X100 as u64) as u32)
}

#[allow(dead_code)]
fn bytes_to_mb_pair(used_bytes: u64, total_bytes: u64) -> Option<(u64, u64)> {
    if total_bytes == 0 {
        return None;
    }
    let total_mb = (total_bytes / 1_048_576).clamp(1, MAX_RAM_MB);
    let used_mb = (used_bytes.min(total_bytes) / 1_048_576).min(total_mb);
    Some((used_mb, total_mb))
}

fn read_cpu_cores() -> Option<u32> {
    std::thread::available_parallelism()
        .ok()
        .map(|n| (n.get() as u32).clamp(1, MAX_CORES))
}

#[cfg(windows)]
fn filetime_u64(ft: windows_sys::Win32::Foundation::FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

#[cfg(windows)]
fn read_cpu_times() -> Option<CpuTimes> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetSystemTimes;

    let mut idle_ft = FILETIME::default();
    let mut kernel_ft = FILETIME::default();
    let mut user_ft = FILETIME::default();
    // SAFETY: all three FILETIME out-pointers refer to live stack values.
    let ok = unsafe { GetSystemTimes(&mut idle_ft, &mut kernel_ft, &mut user_ft) };
    if ok == 0 {
        return None;
    }
    let idle = filetime_u64(idle_ft);
    let kernel = filetime_u64(kernel_ft);
    let user = filetime_u64(user_ft);
    // On Windows, kernel time includes idle time.
    Some(CpuTimes {
        idle,
        total: kernel.saturating_add(user),
    })
}

#[cfg(windows)]
fn read_memory_mb() -> Option<(u64, u64)> {
    use std::mem::size_of;
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: dwLength is initialized to size_of::<MEMORYSTATUSEX>() and pointer is valid.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    if ok == 0 || status.ullTotalPhys == 0 {
        return None;
    }
    let total = status.ullTotalPhys;
    let avail = status.ullAvailPhys.min(total);
    let used = total - avail;
    bytes_to_mb_pair(used, total)
}

#[cfg(windows)]
fn read_load_1m_x100() -> Option<u32> {
    None
}

#[cfg(target_os = "linux")]
fn read_cpu_times() -> Option<CpuTimes> {
    let text = std::fs::read_to_string("/proc/stat").ok()?;
    parse_proc_stat_cpu(&text)
}

#[cfg(target_os = "linux")]
fn read_memory_mb() -> Option<(u64, u64)> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let host = parse_proc_meminfo(&meminfo)?;
    let (used, total) = (|| {
        if let (Ok(max_s), Ok(cur_s)) = (
            std::fs::read_to_string("/sys/fs/cgroup/memory.max"),
            std::fs::read_to_string("/sys/fs/cgroup/memory.current"),
        ) {
            let stat_s = std::fs::read_to_string("/sys/fs/cgroup/memory.stat").ok();
            if let Some(pair) = parse_cgroup_v2_memory(&max_s, &cur_s, stat_s.as_deref(), host.1) {
                return pair;
            }
        }
        if let (Ok(lim_s), Ok(use_s)) = (
            std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes"),
            std::fs::read_to_string("/sys/fs/cgroup/memory/memory.usage_in_bytes"),
        ) {
            let stat_s = std::fs::read_to_string("/sys/fs/cgroup/memory/memory.stat").ok();
            if let Some(pair) = parse_cgroup_v1_memory(&lim_s, &use_s, stat_s.as_deref(), host.1) {
                return pair;
            }
        }
        host
    })();
    bytes_to_mb_pair(used, total)
}

#[cfg(target_os = "linux")]
fn read_load_1m_x100() -> Option<u32> {
    let text = std::fs::read_to_string("/proc/loadavg").ok()?;
    parse_proc_loadavg(&text)
}

struct SamplerState {
    prev_cpu: Option<(CpuTimes, Instant)>,
    last_cpu_pct_x10: Option<u32>,
}

pub struct Sampler {
    state: Mutex<SamplerState>,
}

impl Sampler {
    pub fn new() -> Self {
        let prev_cpu = read_cpu_times().map(|times| (times, Instant::now()));
        Self {
            state: Mutex::new(SamplerState {
                prev_cpu,
                last_cpu_pct_x10: None,
            }),
        }
    }

    pub fn sample(&self) -> HostMetrics {
        let sleep_for = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match (guard.last_cpu_pct_x10, guard.prev_cpu) {
                (None, Some((_, at))) => INITIAL_SAMPLE_DELAY.checked_sub(at.elapsed()),
                _ => None,
            }
        };
        if let Some(delay) = sleep_for {
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
        }

        let cpu_pct_x10 = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match guard.prev_cpu {
                None => {
                    guard.prev_cpu = read_cpu_times().map(|times| (times, Instant::now()));
                    guard.last_cpu_pct_x10
                }
                Some((prev, at)) => {
                    let elapsed = at.elapsed();
                    let need_read = (guard.last_cpu_pct_x10.is_none()
                        && elapsed >= INITIAL_SAMPLE_DELAY)
                        || elapsed >= MIN_REFRESH_INTERVAL;
                    if need_read {
                        let now = Instant::now();
                        if let Some(curr) = read_cpu_times() {
                            if let Some(pct) = cpu_percent_x10(prev, curr) {
                                guard.last_cpu_pct_x10 = Some(pct);
                            }
                            guard.prev_cpu = Some((curr, now));
                        }
                    }
                    guard.last_cpu_pct_x10
                }
            }
        };

        let (ram_used_mb, ram_total_mb) = match read_memory_mb() {
            Some((used, total)) => (Some(used), Some(total)),
            None => (None, None),
        };
        HostMetrics {
            cpu_pct_x10,
            ram_used_mb,
            ram_total_mb,
            load_1m_x100: read_load_1m_x100(),
            cpu_cores: read_cpu_cores(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_percent_delta_calculation() {
        assert_eq!(
            cpu_percent_x10(
                CpuTimes { idle: 500, total: 1000 },
                CpuTimes { idle: 500, total: 1000 }
            ),
            None
        );
        assert_eq!(
            cpu_percent_x10(
                CpuTimes { idle: 500, total: 1000 },
                CpuTimes { idle: 400, total: 900 }
            ),
            None
        );
        assert_eq!(
            cpu_percent_x10(
                CpuTimes { idle: 100, total: 200 },
                CpuTimes { idle: 200, total: 300 }
            ),
            Some(0)
        );
        assert_eq!(
            cpu_percent_x10(
                CpuTimes { idle: 100, total: 200 },
                CpuTimes { idle: 100, total: 300 }
            ),
            Some(1000)
        );
        assert_eq!(
            cpu_percent_x10(
                CpuTimes { idle: 1000, total: 2000 },
                CpuTimes { idle: 1755, total: 3000 }
            ),
            Some(245)
        );
        // If idle delta somehow exceeds total delta, clamp to 0%.
        assert_eq!(
            cpu_percent_x10(
                CpuTimes { idle: 100, total: 200 },
                CpuTimes { idle: 250, total: 300 }
            ),
            Some(0)
        );
    }

    #[test]
    fn proc_stat_cpu_parser_excludes_guest_fields() {
        let sample = "cpu  100 20 30 800 50 10 15 5 999 888\ncpu0 50 10 15 400 25 5 7 2 500 400\n";
        let parsed = parse_proc_stat_cpu(sample).unwrap();
        // First 8 fields: 100+20+30+800+50+10+15+5 = 1030, idle = 800+50 = 850
        assert_eq!(
            parsed,
            CpuTimes {
                idle: 850,
                total: 1030
            }
        );
        assert!(parse_proc_stat_cpu("cpu0 1 2 3 4\n").is_none());
        assert!(parse_proc_stat_cpu("cpu  1 2 3\n").is_none());
    }

    #[test]
    fn proc_meminfo_parser_prefers_memavailable_with_fallback() {
        let with_avail = "\
MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:   10240000 kB
Buffers:          512000 kB
Cached:          4096000 kB
";
        let (used, total) = parse_proc_meminfo(with_avail).unwrap();
        assert_eq!(total, 16_384_000 * 1024);
        assert_eq!(used, (16_384_000 - 10_240_000) * 1024);

        let fallback = "\
MemTotal:        8192000 kB
MemFree:         1024000 kB
Buffers:          256000 kB
Cached:          1792000 kB
";
        let (used_fb, total_fb) = parse_proc_meminfo(fallback).unwrap();
        assert_eq!(total_fb, 8_192_000 * 1024);
        assert_eq!(used_fb, (8_192_000 - 3_072_000) * 1024);
        assert!(parse_proc_meminfo("MemTotal: 0 kB\nMemAvailable: 0 kB\n").is_none());
    }

    #[test]
    fn cgroup_memory_parsers_handle_limits_and_inactive_file() {
        let host_total = 16 * 1024 * 1024 * 1024;
        assert_eq!(parse_cgroup_v2_memory("max\n", "1000\n", None, host_total), None);
        assert_eq!(
            parse_cgroup_v2_memory(&(host_total + 1).to_string(), "1000\n", None, host_total),
            None
        );
        let limit = 2 * 1024 * 1024 * 1024u64;
        let current = 900 * 1024 * 1024u64;
        let stat = "anon 500000000\ninactive_file 104857600\n";
        assert_eq!(
            parse_cgroup_v2_memory(&limit.to_string(), &current.to_string(), Some(stat), host_total),
            Some((current - 104_857_600, limit))
        );

        assert_eq!(
            parse_cgroup_v1_memory("9223372036854771712\n", "1000\n", None, host_total),
            None
        );
        let stat_v1 = "cache 200\ntotal_inactive_file 104857600\n";
        assert_eq!(
            parse_cgroup_v1_memory(
                &limit.to_string(),
                &current.to_string(),
                Some(stat_v1),
                host_total
            ),
            Some((current - 104_857_600, limit))
        );
    }

    #[test]
    fn proc_loadavg_parser() {
        assert_eq!(parse_proc_loadavg("0.42 0.31 0.25 1/234 5678\n"), Some(42));
        assert_eq!(parse_proc_loadavg("12.349 8.0 4.0 2/100 123\n"), Some(1235));
        assert_eq!(parse_proc_loadavg("0.00 0.00 0.00 0/1 1\n"), Some(0));
        assert_eq!(parse_proc_loadavg("-0.5 0.0 0.0"), None);
        assert_eq!(parse_proc_loadavg("NaN 0.0 0.0"), None);
        assert_eq!(parse_proc_loadavg(""), None);
    }

    #[test]
    fn live_sampler_reports_valid_metrics() {
        let sampler = Sampler::new();
        let m = sampler.sample();
        assert!(!m.is_empty());
        let cpu = m.cpu_pct_x10.expect("expected live cpu_pct_x10");
        assert!(cpu <= 1000, "cpu out of range: {cpu}");
        let used = m.ram_used_mb.expect("expected live ram_used_mb");
        let total = m.ram_total_mb.expect("expected live ram_total_mb");
        assert!(total >= 1 && total <= MAX_RAM_MB);
        assert!(used <= total);
        let cores = m.cpu_cores.expect("expected live cpu_cores");
        assert!((1..=MAX_CORES).contains(&cores));
        #[cfg(windows)]
        assert!(m.load_1m_x100.is_none());
        #[cfg(target_os = "linux")]
        assert!(m.load_1m_x100.is_some());
    }
}
