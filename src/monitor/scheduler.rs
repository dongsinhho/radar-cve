use super::Config;
#[cfg(not(windows))]
use super::MARKER;
#[cfg(not(windows))]
use std::fs;
use std::{path::Path, process::Command};

fn checked(command: &mut Command) -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let output = command.output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "Scheduler command failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}
#[cfg(not(windows))]
fn unit_dir() -> Result<std::path::PathBuf, String> {
    let root = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| directories::BaseDirs::new().map(|d| d.config_dir().to_path_buf()))
        .ok_or("Cannot find configuration directory")?;
    Ok(root.join("systemd/user"))
}
#[cfg(not(windows))]
fn quote_systemd(path: &Path) -> Result<String, String> {
    let s = path.to_str().ok_or("Executable path is not UTF-8")?;
    if s.chars().any(char::is_control) {
        return Err("Executable path contains control characters".into());
    }
    Ok(format!(
        "\"{}\"",
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
            .replace('$', "$$")
    ))
}
#[cfg(not(windows))]
fn units(cfg: &Config) -> Result<(String, String), String> {
    let exe = quote_systemd(&cfg.executable)?;
    let service = format!(
        "{MARKER}\n[Unit]\nDescription=radar-cve scheduled scan\n[Service]\nType=oneshot\nExecStart={exe} scheduled-run\nTimeoutStartSec=0\n"
    );
    let calendar = match cfg.frequency.as_str() {
        "daily" => format!("*-*-* {}:00", cfg.time),
        "weekly" => {
            let day = match cfg.day.as_str() {
                "monday" => "Mon",
                "tuesday" => "Tue",
                "wednesday" => "Wed",
                "thursday" => "Thu",
                "friday" => "Fri",
                "saturday" => "Sat",
                _ => "Sun",
            };
            format!("{day} *-*-* {}:00", cfg.time)
        }
        "monthly" => format!(
            "*-*-{:02} {}:00",
            cfg.day.parse::<u8>().map_err(|_| "Invalid day")?,
            cfg.time
        ),
        _ => return Err("Invalid frequency".into()),
    };
    let timer = format!(
        "{MARKER}\n[Unit]\nDescription=radar-cve timer\n[Timer]\nOnCalendar={calendar}\nPersistent=true\nUnit=radar-cve.service\n[Install]\nWantedBy=timers.target\n"
    );
    Ok((service, timer))
}
#[cfg(not(windows))]
fn systemctl() -> Command {
    let mut cmd = Command::new("systemctl");
    cmd.arg("--user");
    cmd
}
#[cfg(not(windows))]
fn ensure_owned(path: &Path) -> Result<(), String> {
    if path.exists()
        && !fs::read_to_string(path)
            .map_err(|e| e.to_string())?
            .starts_with(MARKER)
    {
        return Err(format!(
            "Refusing to replace unmanaged unit {}",
            path.display()
        ));
    }
    Ok(())
}
#[cfg(not(windows))]
pub fn install(cfg: &Config, _base: &Path, _existing: bool) -> Result<(), String> {
    let dir = unit_dir()?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let service = dir.join("radar-cve.service");
    let timer = dir.join("radar-cve.timer");
    ensure_owned(&service)?;
    ensure_owned(&timer)?;
    let old_service = fs::read(&service).ok();
    let old_timer = fs::read(&timer).ok();
    let old_enabled =
        old_timer.is_some() && checked(systemctl().args(["is-enabled", "radar-cve.timer"])).is_ok();
    let old_active =
        old_timer.is_some() && checked(systemctl().args(["is-active", "radar-cve.timer"])).is_ok();
    let (a, b) = units(cfg)?;
    let result = (|| {
        super::atomic(&service, a.as_bytes())?;
        super::atomic(&timer, b.as_bytes())?;
        checked(systemctl().arg("daemon-reload"))?;
        checked(systemctl().args(["enable", "--now", "radar-cve.timer"]))?;
        checked(systemctl().args(["is-enabled", "radar-cve.timer"]))?;
        checked(systemctl().args(["is-active", "radar-cve.timer"]))?;
        Ok(())
    })();
    if result.is_err() {
        if !old_enabled {
            let _ = checked(systemctl().args(["disable", "--now", "radar-cve.timer"]));
        } else if !old_active {
            let _ = checked(systemctl().args(["stop", "radar-cve.timer"]));
        }
        for (p, old) in [(&service, old_service), (&timer, old_timer)] {
            match old {
                Some(v) => {
                    let _ = super::atomic(p, &v);
                }
                None => {
                    let _ = fs::remove_file(p);
                }
            }
        }
        let _ = checked(systemctl().arg("daemon-reload"));
        if old_active {
            let _ = checked(systemctl().args(["start", "radar-cve.timer"]));
        }
    }
    result
}
#[cfg(not(windows))]
pub fn set_enabled(enabled: bool, _base: &Path) -> Result<(), String> {
    let p = unit_dir()?.join("radar-cve.timer");
    ensure_owned(&p)?;
    if !p.exists() {
        return Err("Schedule is not installed".into());
    }
    checked(systemctl().args([
        if enabled { "enable" } else { "disable" },
        "--now",
        "radar-cve.timer",
    ]))?;
    Ok(())
}
#[cfg(not(windows))]
pub fn status(_base: &Path) -> Result<(), String> {
    let output =
        checked(systemctl().args(["list-timers", "--all", "--no-pager", "radar-cve.timer"]))?;
    println!("{output}");
    Ok(())
}
#[cfg(not(windows))]
pub fn remove(_base: &Path) -> Result<(), String> {
    let dir = unit_dir()?;
    let service = dir.join("radar-cve.service");
    let timer = dir.join("radar-cve.timer");
    ensure_owned(&service)?;
    ensure_owned(&timer)?;
    if !service.exists() && !timer.exists() {
        return Ok(());
    }
    if timer.exists() {
        checked(systemctl().args(["disable", "--now", "radar-cve.timer"]))?;
    }
    for file in [service, timer] {
        if file.exists() {
            fs::remove_file(file).map_err(|e| e.to_string())?;
        }
    }
    checked(systemctl().arg("daemon-reload"))?;
    Ok(())
}

#[cfg(windows)]
fn task_name() -> String {
    use sha2::{Digest, Sha256};
    let user = format!(
        "{}\\{}",
        std::env::var("USERDOMAIN").unwrap_or_default(),
        std::env::var("USERNAME").unwrap_or_default()
    );
    let hash = format!("{:x}", Sha256::digest(user.as_bytes()));
    format!("radar-cve-{}", &hash[..12])
}
#[cfg(windows)]
fn task_exists(name: &str) -> bool {
    Command::new("schtasks.exe")
        .args(["/Query", "/TN", name])
        .output()
        .is_ok_and(|o| o.status.success())
}
#[cfg(windows)]
pub fn install(cfg: &Config, _base: &Path, existing: bool) -> Result<(), String> {
    let name = task_name();
    if task_exists(&name) && !existing {
        return Err(
            "A task with this name already exists and is not managed by this installation".into(),
        );
    }
    let exe = cfg
        .executable
        .to_str()
        .ok_or("Executable path is not UTF-8")?;
    if exe.contains(['"', '%']) {
        return Err("Executable path contains unsupported characters".into());
    }
    let action = format!("\"{exe}\" scheduled-run");
    let mut cmd = Command::new("schtasks.exe");
    cmd.args([
        "/Create",
        "/F",
        "/TN",
        &name,
        "/TR",
        &action,
        "/SC",
        &cfg.frequency.to_uppercase(),
        "/ST",
        &cfg.time,
        "/IT",
    ]);
    if cfg.frequency == "weekly" {
        let d = cfg.day[..3].to_uppercase();
        cmd.args(["/D", &d]);
    } else if cfg.frequency == "monthly" {
        cmd.args(["/D", &cfg.day]);
    }
    checked(&mut cmd)?;
    if !task_exists(&name) {
        return Err("Task registration could not be verified".into());
    }
    Ok(())
}
#[cfg(windows)]
pub fn set_enabled(enabled: bool, _base: &Path) -> Result<(), String> {
    let name = task_name();
    checked(Command::new("schtasks.exe").args([
        "/Change",
        "/TN",
        &name,
        if enabled { "/ENABLE" } else { "/DISABLE" },
    ]))?;
    Ok(())
}
#[cfg(windows)]
pub fn status(_base: &Path) -> Result<(), String> {
    let name = task_name();
    let output =
        checked(Command::new("schtasks.exe").args(["/Query", "/TN", &name, "/V", "/FO", "LIST"]))?;
    println!("{output}");
    Ok(())
}
#[cfg(windows)]
pub fn remove(base: &Path) -> Result<(), String> {
    let name = task_name();
    if task_exists(&name) {
        if !base.join("config.toml").exists() {
            return Err("Refusing to remove task without a managed configuration".into());
        }
        checked(Command::new("schtasks.exe").args(["/Delete", "/TN", &name, "/F"]))?;
    }
    Ok(())
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;
    #[test]
    fn escapes_systemd_special_characters() {
        let out = quote_systemd(Path::new("/tmp/a b%$\\\"c")).unwrap();
        assert_eq!(out, "\"/tmp/a b%%$$\\\\\\\"c\"");
    }
}
