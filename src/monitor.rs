use clap::{Args, Subcommand};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(not(windows))]
const MARKER: &str = "# Managed by radar-cve";
#[derive(Args, Debug)]
pub struct InstallArgs {
    #[arg(long, conflicts_with_all=["weekly","monthly"])]
    daily: bool,
    #[arg(long, conflicts_with_all=["daily","monthly"])]
    weekly: bool,
    #[arg(long, conflicts_with_all=["daily","weekly"])]
    monthly: bool,
    /// Weekday for weekly or day 1-28 for monthly.
    #[arg(long)]
    day: Option<String>,
    /// Local time in HH:MM.
    #[arg(long, default_value = "09:00")]
    at: String,
    /// Scan all eligible local filesystems.
    #[arg(long, conflicts_with = "path")]
    all: bool,
    /// Project root to scan, may be repeated. Without paths, scan global tools.
    #[arg(long)]
    path: Vec<PathBuf>,
    /// Allow names with an unknown source to be sent to OSV.
    #[arg(long)]
    include_unknown_source: bool,
    /// Exclude package names using glob patterns.
    #[arg(long)]
    exclude_package: Vec<String>,
    /// Exclude directories using glob patterns.
    #[arg(long)]
    exclude_dir: Vec<String>,
    /// Minimum notification severity: all, low, medium, high or critical.
    #[arg(long, default_value = "high")]
    severity: String,
    /// Acknowledge that names and versions are sent to OSV.
    #[arg(long)]
    ack_network: bool,
}
#[derive(Subcommand, Debug)]
pub enum ScheduleCommand {
    Enable,
    Disable,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Config {
    frequency: String,
    day: String,
    time: String,
    scope: String,
    paths: Vec<PathBuf>,
    include_unknown_source: bool,
    exclude_package: Vec<String>,
    exclude_dir: Vec<String>,
    severity: String,
    executable: PathBuf,
}
#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    last_attempt: u64,
    last_complete: Option<u64>,
    last_result: String,
    profiles: BTreeMap<String, Profile>,
    failure_notified: bool,
}
#[derive(Debug, Default, Serialize, Deserialize)]
struct Profile {
    active: BTreeMap<String, u8>,
    delivered: BTreeMap<String, u8>,
}
fn profile_key(cfg: &Config) -> Result<String, String> {
    let bytes = serde_json::to_vec(&(
        &cfg.scope,
        &cfg.paths,
        cfg.include_unknown_source,
        &cfg.exclude_package,
        &cfg.exclude_dir,
        &cfg.severity,
    ))
    .map_err(|e| e.to_string())?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
fn base_dir() -> Result<PathBuf, String> {
    directories::ProjectDirs::from("", "", "radar-cve")
        .map(|p| p.config_dir().to_path_buf())
        .ok_or("Unable to locate user configuration directory".into())
}
fn prepare(base: &Path) -> Result<(), String> {
    fs::create_dir_all(base).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(base, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    Ok(())
}
fn atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("Invalid file path")?;
    let mut file = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    file.write_all(data).map_err(|e| e.to_string())?;
    file.as_file().sync_all().map_err(|e| e.to_string())?;
    file.persist(path).map_err(|e| e.error.to_string())?;
    Ok(())
}
fn lock(base: &Path) -> Result<fs::File, String> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(base.join("monitor.lock"))
        .map_err(|e| e.to_string())?;
    FileExt::try_lock_exclusive(&file)
        .map_err(|_| "Another radar-cve operation is running".to_string())?;
    Ok(file)
}
fn config(base: &Path) -> Result<Config, String> {
    let text = fs::read_to_string(base.join("config.toml"))
        .map_err(|e| format!("Cannot read configuration: {e}"))?;
    let cfg: Config = toml::from_str(&text).map_err(|e| format!("Invalid configuration: {e}"))?;
    validate(&cfg)?;
    Ok(cfg)
}
fn validate(cfg: &Config) -> Result<(), String> {
    let time = cfg.time.as_bytes();
    if time.len() != 5
        || time[2] != b':'
        || !time
            .iter()
            .enumerate()
            .all(|(i, c)| i == 2 || c.is_ascii_digit())
        || cfg.time[..2].parse::<u8>().unwrap_or(99) > 23
        || cfg.time[3..].parse::<u8>().unwrap_or(99) > 59
    {
        return Err("Time must be HH:MM".into());
    }
    match cfg.frequency.as_str() {
        "daily" if cfg.day.is_empty() => (),
        "weekly"
            if [
                "monday",
                "tuesday",
                "wednesday",
                "thursday",
                "friday",
                "saturday",
                "sunday",
            ]
            .contains(&cfg.day.as_str()) => {}
        "monthly" if cfg.day.parse::<u8>().is_ok_and(|d| (1..=28).contains(&d)) => (),
        _ => return Err("Invalid schedule day or frequency".into()),
    }
    if !matches!(cfg.scope.as_str(), "global" | "all" | "projects")
        || (cfg.scope == "projects" && cfg.paths.is_empty())
        || (cfg.scope != "projects" && !cfg.paths.is_empty())
    {
        return Err("Invalid scan scope".into());
    }
    if cfg.paths.iter().any(|p| !p.is_absolute() || !p.is_dir()) {
        return Err("Project paths must be existing absolute directories".into());
    }
    if !matches!(
        cfg.severity.as_str(),
        "all" | "low" | "medium" | "high" | "critical"
    ) {
        return Err("Invalid notification severity".into());
    }
    if !cfg.executable.is_absolute() || !cfg.executable.is_file() {
        return Err("Configured executable is missing".into());
    }
    if cfg
        .executable
        .to_string_lossy()
        .chars()
        .any(char::is_control)
    {
        return Err("Executable path contains control characters".into());
    }
    crate::patterns(&cfg.exclude_package).map_err(|e| format!("Invalid package pattern: {e}"))?;
    crate::patterns(&cfg.exclude_dir).map_err(|e| format!("Invalid directory pattern: {e}"))?;
    Ok(())
}
fn prompt(label: &str, default: &str) -> Result<String, String> {
    print!("{label} [{default}]: ");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    if io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?
        == 0
    {
        return Err("Setup cancelled".into());
    }
    Ok(if line.trim().is_empty() {
        default.to_string()
    } else {
        line.trim().to_string()
    })
}
pub fn install(mut args: InstallArgs) -> Result<(), String> {
    if !args.ack_network {
        if !io::stdin().is_terminal() {
            return Err(
                "Use --ack-network to confirm package names and versions are sent to OSV".into(),
            );
        }
        println!(
            "OSV receives package names, ecosystems, versions and your IP address. Preview with scan --preview first."
        );
        if prompt("Continue? (yes/no)", "no")?.to_lowercase() != "yes" {
            return Err("Setup cancelled".into());
        }
        if !args.daily && !args.weekly && !args.monthly {
            match prompt("Frequency (daily/weekly/monthly)", "daily")?.as_str() {
                "daily" => args.daily = true,
                "weekly" => args.weekly = true,
                "monthly" => args.monthly = true,
                _ => return Err("Invalid frequency".into()),
            }
        }
        if !args.all && args.path.is_empty() {
            match prompt("Scope (global/all/path)", "global")?.as_str() {
                "global" => (),
                "all" => args.all = true,
                "path" => args
                    .path
                    .push(PathBuf::from(prompt("Project directory", ".")?)),
                _ => return Err("Invalid scope".into()),
            }
        }
        args.at = prompt("Local scan time HH:MM", &args.at)?;
        args.severity = prompt(
            "Minimum severity (all/low/medium/high/critical)",
            &args.severity,
        )?;
        if args.day.is_none() && args.weekly {
            args.day = Some(prompt("Weekday", "monday")?);
        }
        if args.day.is_none() && args.monthly {
            args.day = Some(prompt("Day of month (1-28)", "1")?);
        }
    }
    let frequency = if args.weekly {
        "weekly"
    } else if args.monthly {
        "monthly"
    } else {
        "daily"
    };
    let day = args
        .day
        .unwrap_or_else(|| match frequency {
            "weekly" => "monday".into(),
            "monthly" => "1".into(),
            _ => String::new(),
        })
        .to_lowercase();
    let paths = args
        .path
        .iter()
        .map(|p| {
            p.canonicalize()
                .map_err(|e| format!("{}: {e}", p.display()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let cfg = Config {
        frequency: frequency.into(),
        day,
        time: args.at,
        scope: if args.all {
            "all"
        } else if paths.is_empty() {
            "global"
        } else {
            "projects"
        }
        .into(),
        paths,
        include_unknown_source: args.include_unknown_source,
        exclude_package: args.exclude_package,
        exclude_dir: args.exclude_dir,
        severity: args.severity.to_lowercase(),
        executable: std::env::current_exe().map_err(|e| e.to_string())?,
    };
    validate(&cfg)?;
    let base = base_dir()?;
    prepare(&base)?;
    let _lock = lock(&base)?;
    let previous = fs::read(base.join("config.toml")).ok();
    let previous_cfg = previous
        .as_ref()
        .map(|bytes| {
            let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
            let previous: Config = toml::from_str(text).map_err(|e| e.to_string())?;
            Ok::<_, String>(previous)
        })
        .transpose()?;
    let data = toml::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
    atomic(&base.join("config.toml"), data.as_bytes())?;
    if let Err(e) = scheduler::install(&cfg, &base, previous_cfg.as_ref()) {
        if let Some(bytes) = previous {
            let _ = atomic(&base.join("config.toml"), &bytes);
        } else {
            let _ = fs::remove_file(base.join("config.toml"));
        }
        return Err(e);
    }
    println!(
        "Scheduled {} at {} ({}). Configuration: {}",
        cfg.frequency,
        cfg.time,
        cfg.scope,
        base.display()
    );
    Ok(())
}
pub fn schedule(action: ScheduleCommand) -> Result<(), String> {
    let base = base_dir()?;
    prepare(&base)?;
    let _lock = lock(&base)?;
    let _cfg = config(&base)?;
    scheduler::set_enabled(matches!(action, ScheduleCommand::Enable), &base)
}
pub fn status() -> Result<(), String> {
    let base = base_dir()?;
    let cfg = config(&base)?;
    println!(
        "Schedule: {} {} {}. Scope: {}",
        cfg.frequency, cfg.day, cfg.time, cfg.scope
    );
    let state = load_state(&base)?;
    println!(
        "Last attempt: {}. Last complete: {}. Result: {}",
        state.last_attempt,
        state
            .last_complete
            .map(|v| v.to_string())
            .unwrap_or_else(|| "never".into()),
        state.last_result
    );
    #[cfg(not(windows))]
    {
        let present = Command::new("notify-send")
            .arg("--version")
            .output()
            .is_ok_and(|v| v.status.success());
        if present {
            println!("notify-send is available. Run test-notification to verify desktop delivery.");
        } else {
            println!("notify-send is unavailable. Install it to receive desktop notifications.");
        }
    }
    scheduler::status(&base)
}
pub fn uninstall(purge: bool) -> Result<(), String> {
    let base = base_dir()?;
    prepare(&base)?;
    let _lock = lock(&base)?;
    scheduler::remove(&base)?;
    if purge {
        for name in ["config.toml", "state.json", "last-report.json"] {
            match fs::remove_file(base.join(name)) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.to_string()),
            }
        }
    }
    println!(
        "Schedule removed{}",
        if purge {
            " and saved data deleted"
        } else {
            ". Saved data retained"
        }
    );
    Ok(())
}
fn load_state(base: &Path) -> Result<State, String> {
    match fs::read(base.join("state.json")) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("Invalid state: {e}")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(State::default()),
        Err(e) => Err(e.to_string()),
    }
}
fn fingerprint(f: &serde_json::Value) -> Option<(String, u8)> {
    let p = f.get("package")?;
    let eco = p.get("ecosystem")?.as_str()?;
    let name = p.get("name")?.as_str()?;
    let version = p.get("version")?.as_str()?;
    let advisory = f.get("advisory")?.as_str()?;
    let mut aliases: Vec<&str> = f
        .get("aliases")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .filter(|s| s.starts_with("CVE-"))
                .collect()
        })
        .unwrap_or_default();
    aliases.sort_unstable();
    let identity = serde_json::to_vec(&(
        eco,
        name,
        version,
        aliases.first().copied().unwrap_or(advisory),
    ))
    .ok()?;
    let hash = format!("{:x}", Sha256::digest(identity));
    let rank = match f
        .get("severity")
        .and_then(|v| v.as_str())
        .unwrap_or("UNKNOWN")
    {
        "LOW" => 1,
        "MEDIUM" | "MODERATE" => 2,
        "HIGH" => 3,
        "CRITICAL" => 4,
        _ => 0,
    };
    Some((hash, rank))
}
fn threshold(s: &str) -> u8 {
    match s {
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 0,
    }
}
fn current_findings(report: &serde_json::Value, min: u8) -> Result<BTreeMap<String, u8>, String> {
    let findings = report
        .get("findings")
        .and_then(|v| v.as_array())
        .ok_or("Invalid scan report")?;
    let mut map = BTreeMap::new();
    for f in findings {
        let (key, rank) = fingerprint(f).ok_or("Invalid finding")?;
        if rank == 0 || rank >= min {
            map.entry(key)
                .and_modify(|old: &mut u8| *old = (*old).max(rank))
                .or_insert(rank);
        }
    }
    Ok(map)
}
fn update_state(
    state: &mut Profile,
    current: &BTreeMap<String, u8>,
    complete: bool,
    delivered: bool,
) {
    if complete {
        state.active = current.clone();
        state.delivered.retain(|k, _| current.contains_key(k));
    } else {
        for (k, v) in current {
            state
                .active
                .entry(k.clone())
                .and_modify(|n| *n = (*n).max(*v))
                .or_insert(*v);
        }
    }
    if delivered {
        for (k, v) in current {
            state.delivered.insert(k.clone(), *v);
        }
    }
}
fn new_count(state: &Profile, current: &BTreeMap<String, u8>) -> usize {
    current
        .iter()
        .filter(|(k, v)| state.delivered.get(*k).is_none_or(|old| **v > *old))
        .count()
}
fn notify(message: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONWARNING, MB_OK};
        #[link(name = "user32")]
        unsafe extern "system" {
            fn MessageBoxTimeoutW(
                hwnd: *mut std::ffi::c_void,
                text: *const u16,
                title: *const u16,
                style: u32,
                language: u16,
                timeout: u32,
            ) -> i32;
        }
        let wide: Vec<u16> = message.encode_utf16().chain(Some(0)).collect();
        let title: Vec<u16> = "radar-cve".encode_utf16().chain(Some(0)).collect();
        let result = unsafe {
            MessageBoxTimeoutW(
                std::ptr::null_mut(),
                wide.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONWARNING,
                0,
                15_000,
            )
        };
        if result == 0 {
            return Err("Windows popup could not be displayed".into());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let mut child = Command::new("notify-send")
            .args(["--urgency=critical", "radar-cve", message])
            .spawn()
            .map_err(|e| format!("Cannot invoke notify-send: {e}"))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let status = loop {
            match child
                .try_wait()
                .map_err(|e| format!("Cannot wait for notification: {e}"))?
            {
                Some(status) => break status,
                None if std::time::Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Desktop notification timed out".into());
                }
                None => std::thread::sleep(std::time::Duration::from_millis(100)),
            }
        };
        if !status.success() {
            return Err("Desktop notification failed".into());
        }
        Ok(())
    }
}
fn scan_command(cfg: &Config) -> Command {
    let mut command = Command::new(&cfg.executable);
    command.args(["scan", "--json"]);
    if cfg.scope == "all" {
        command.arg("--all");
    } else if cfg.scope == "projects" {
        command.args(&cfg.paths);
    }
    if cfg.include_unknown_source {
        command.arg("--include-unknown-source");
    }
    for p in &cfg.exclude_package {
        command.args(["--exclude-package", p]);
    }
    for p in &cfg.exclude_dir {
        command.args(["--exclude-dir", p]);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    command
}
pub fn scheduled_run() -> Result<(), String> {
    let base = base_dir()?;
    prepare(&base)?;
    let _lock = lock(&base)?;
    let cfg = config(&base)?;
    let mut state = load_state(&base)?;
    state.last_attempt = now();
    let result = (|| -> Result<(serde_json::Value, bool, BTreeMap<String, u8>), String> {
        let output = scan_command(&cfg)
            .output()
            .map_err(|e| format!("Cannot start scan: {e}"))?;
        if !matches!(output.status.code(), Some(0..=2)) {
            return Err("Scan process failed".into());
        }
        let report: serde_json::Value =
            serde_json::from_slice(&output.stdout).map_err(|_| "Invalid scan report")?;
        let complete = report.get("status").and_then(|v| v.as_str()) == Some("complete")
            && matches!(output.status.code(), Some(0 | 1));
        let current = current_findings(&report, threshold(&cfg.severity))?;
        Ok((report, complete, current))
    })();
    match result {
        Ok((report, complete, current)) => {
            let profile = state.profiles.entry(profile_key(&cfg)?).or_default();
            let count = new_count(profile, &current);
            atomic(
                &base.join("last-report.json"),
                &serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?,
            )?;
            let delivered = if count > 0 {
                match notify(&format!(
                    "{count} new or escalated findings. Run radar-cve report for details."
                )) {
                    Ok(()) => true,
                    Err(e) => {
                        state.last_result = format!("Notification failed: {e}");
                        false
                    }
                }
            } else {
                false
            };
            update_state(profile, &current, complete, delivered);
            if complete {
                state.last_complete = Some(state.last_attempt);
                state.failure_notified = false;
                if count == 0 || delivered {
                    state.last_result = "complete".into();
                }
            } else {
                if count == 0 || delivered {
                    state.last_result = "incomplete scan".into();
                }
                if !state.failure_notified
                    && notify("Scan incomplete. Run radar-cve status and report.").is_ok()
                {
                    state.failure_notified = true;
                }
            }
        }
        Err(e) => {
            state.last_result = e;
            if !state.failure_notified && notify("Scan failed. Run radar-cve status.").is_ok() {
                state.failure_notified = true;
            }
        }
    }
    atomic(
        &base.join("state.json"),
        &serde_json::to_vec_pretty(&state).map_err(|e| e.to_string())?,
    )?;
    if state.last_result == "complete" {
        Ok(())
    } else {
        Err(state.last_result)
    }
}
pub fn report() -> Result<(), String> {
    let base = base_dir()?;
    let data = fs::read_to_string(base.join("last-report.json"))
        .map_err(|e| format!("No report available: {e}"))?;
    println!("{data}");
    Ok(())
}
pub fn test_notification() -> Result<(), String> {
    notify("This is a radar-cve notification test.")
}

mod scheduler;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn alert_lifecycle_preserves_partial_and_retries_failed_delivery() {
        let mut state = Profile::default();
        let one = BTreeMap::from([("id".to_string(), 3)]);
        assert_eq!(new_count(&state, &one), 1);
        update_state(&mut state, &one, true, false);
        assert_eq!(new_count(&state, &one), 1);
        update_state(&mut state, &one, true, true);
        assert_eq!(new_count(&state, &one), 0);
        let higher = BTreeMap::from([("id".to_string(), 4)]);
        assert_eq!(new_count(&state, &higher), 1);
        update_state(&mut state, &BTreeMap::new(), false, false);
        assert!(state.active.contains_key("id"));
        assert!(state.delivered.contains_key("id"));
        update_state(&mut state, &BTreeMap::new(), true, false);
        assert!(state.active.is_empty());
        assert!(state.delivered.is_empty());
        assert_eq!(new_count(&state, &one), 1);
    }
    #[test]
    fn finding_fingerprint_uses_alias_and_does_not_expose_names() {
        let f = json!({"package":{"ecosystem":"npm","name":"private-name","version":"1.0.0"},"advisory":"GHSA-foo","aliases":["CVE-2020-0001"],"severity":"HIGH"});
        let (id, rank) = fingerprint(&f).unwrap();
        assert_eq!(rank, 3);
        assert_eq!(id.len(), 64);
        assert!(!id.contains("private"));
        let mut g = f.clone();
        g["advisory"] = json!("GHSA-other");
        assert_eq!(fingerprint(&g).unwrap().0, id);
    }
    #[test]
    fn lock_prevents_overlapping_runs() {
        let dir = tempfile::tempdir().unwrap();
        let first = lock(dir.path()).unwrap();
        assert!(lock(dir.path()).is_err());
        drop(first);
        assert!(lock(dir.path()).is_ok());
    }
    #[test]
    fn unknown_severity_remains_visible_at_high_threshold() {
        let report = json!({"findings":[{"package":{"ecosystem":"npm","name":"a","version":"1.0.0"},"advisory":"GHSA-a","severity":"UNKNOWN"},{"package":{"ecosystem":"npm","name":"b","version":"1.0.0"},"advisory":"GHSA-b","severity":"LOW"}]});
        assert_eq!(current_findings(&report, 3).unwrap().len(), 1);
    }
}
