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
pub fn install(cfg: &Config, _base: &Path, _existing: Option<&Config>) -> Result<(), String> {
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
#[cfg(any(windows, test))]
fn task_action_matches(xml: &str, exe: &Path) -> bool {
    let Ok(doc) = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}')) else {
        return false;
    };
    let actions: Vec<_> = doc
        .descendants()
        .filter(|n| n.has_tag_name("Actions"))
        .collect();
    if actions.len() != 1 {
        return false;
    }
    let entries: Vec<_> = actions[0].children().filter(|n| n.is_element()).collect();
    if entries.len() != 1 || !entries[0].has_tag_name("Exec") {
        return false;
    }
    let children: Vec<_> = entries[0].children().filter(|n| n.is_element()).collect();
    if children.len() != 2 {
        return false;
    }
    let values = |name| -> Vec<_> {
        children
            .iter()
            .filter(|n| n.has_tag_name(name))
            .map(|n| n.text().unwrap_or(""))
            .collect()
    };
    let command = values("Command");
    let arguments = values("Arguments");
    command.len() == 1
        && arguments == ["scheduled-run"]
        && exe.to_str().is_some_and(|p| {
            let value = command[0]
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(command[0]);
            value.eq_ignore_ascii_case(p)
        })
}

// Canonicalize the whole scheduler definition, ignoring only the enabled flag,
// which is intentionally changed by schedule enable/disable.
#[cfg(any(windows, test))]
fn task_definition(xml: &str, ignore_enabled: bool) -> Result<Vec<String>, String> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("Invalid task XML: {e}"))?;
    fn visit(node: roxmltree::Node<'_, '_>, output: &mut Vec<String>, ignore_enabled: bool) {
        if node.is_element() {
            if ignore_enabled
                && node.has_tag_name("Enabled")
                && node.parent().is_some_and(|p| p.has_tag_name("Settings"))
            {
                return;
            }
            let name = node.tag_name();
            output.push(format!("element:{:?}:{:?}", name.namespace(), name.name()));
            let mut attrs: Vec<_> = node
                .attributes()
                .map(|a| {
                    format!(
                        "attribute:{:?}:{:?}:{:?}",
                        a.namespace(),
                        a.name(),
                        a.value()
                    )
                })
                .collect();
            attrs.sort();
            output.extend(attrs);
            for child in node.children() {
                visit(child, output, ignore_enabled);
            }
            output.push("end".into());
        } else if node.is_text() {
            let text = node.text().unwrap_or("").trim();
            if !text.is_empty() {
                output.push(format!("text:{text:?}"));
            }
        }
    }
    let mut result = Vec::new();
    visit(doc.root_element(), &mut result, ignore_enabled);
    Ok(result)
}

#[cfg(windows)]
fn task_xml(name: &str) -> Result<Vec<u8>, String> {
    let output = Command::new("schtasks.exe")
        .args(["/Query", "/TN", name, "/XML"])
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err("Unable to read existing task".into());
    }
    Ok(output.stdout)
}
#[cfg(windows)]
fn xml_text(bytes: &[u8]) -> Result<String, String> {
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.get(1) == Some(&0) {
        let bytes = bytes.strip_prefix(&[0xff, 0xfe]).unwrap_or(bytes);
        if !bytes.len().is_multiple_of(2) {
            return Err("Invalid task XML encoding".into());
        }
        let words: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect();
        String::from_utf16(&words).map_err(|e| e.to_string())
    } else {
        String::from_utf8(bytes.to_vec()).map_err(|e| e.to_string())
    }
}
#[cfg(windows)]
fn matching_task(name: &str, cfg: &Config) -> Result<Vec<u8>, String> {
    let xml = task_xml(name)?;
    if !task_action_matches(&xml_text(&xml)?, &cfg.executable) {
        return Err(
            "Refusing to modify a task whose action does not match the saved configuration".into(),
        );
    }
    Ok(xml)
}
#[cfg(windows)]
fn owned_task(name: &str, cfg: &Config, base: &Path) -> Result<Vec<u8>, String> {
    let current = matching_task(name, cfg)?;
    let saved = std::fs::read(base.join("task-owner.xml")).map_err(|_| {
        "Task ownership snapshot is missing. Remove the old schedule using the version that installed it before upgrading."
    })?;
    if task_definition(&xml_text(&saved)?, true)? != task_definition(&xml_text(&current)?, true)? {
        return Err("Refusing to modify a task whose definition changed outside radar-cve".into());
    }
    Ok(current)
}
#[cfg(windows)]
fn stored_config(base: &Path) -> Result<Config, String> {
    let text = std::fs::read_to_string(base.join("config.toml"))
        .map_err(|_| "Refusing to modify task without a readable managed configuration")?;
    toml::from_str(&text).map_err(|e| format!("Invalid managed configuration: {e}"))
}
#[cfg(any(windows, test))]
fn update_or_restore(
    update: impl FnOnce() -> Result<(), String>,
    backup: Option<&[u8]>,
    restore: impl FnOnce(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    match update() {
        Ok(()) => Ok(()),
        Err(update_error) => {
            if let Some(xml) = backup
                && let Err(restore_error) = restore(xml)
            {
                return Err(format!(
                    "Task update failed: {update_error}; restoration failed: {restore_error}"
                ));
            }
            Err(update_error)
        }
    }
}
#[cfg(windows)]
fn restore_task(name: &str, xml: &[u8], expected_executable: &Path) -> Result<(), String> {
    use std::io::Write;
    let mut file = tempfile::NamedTempFile::new().map_err(|e| e.to_string())?;
    file.write_all(xml).map_err(|e| e.to_string())?;
    let path = file.into_temp_path();
    checked(
        Command::new("schtasks.exe")
            .args(["/Create", "/F", "/TN", name, "/XML"])
            .arg(&path),
    )?;
    let current = xml_text(&task_xml(name)?)?;
    if !task_action_matches(&current, expected_executable)
        || task_definition(&current, false)? != task_definition(&xml_text(xml)?, false)?
    {
        return Err("Restored task definition does not match its backup".into());
    }
    Ok(())
}
#[cfg(windows)]
pub fn install(cfg: &Config, base: &Path, existing: Option<&Config>) -> Result<(), String> {
    let name = task_name();
    let backup = if task_exists(&name) {
        Some(owned_task(
            &name,
            existing
                .ok_or("A task with this name already exists without a managed configuration")?,
            base,
        )?)
    } else {
        None
    };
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
    if backup.is_some() {
        cmd.arg("/F");
    }
    if cfg.frequency == "weekly" {
        let d = cfg.day[..3].to_uppercase();
        cmd.args(["/D", &d]);
    } else if cfg.frequency == "monthly" {
        cmd.args(["/D", &cfg.day]);
    }
    update_or_restore(
        || {
            checked(&mut cmd)?;
            let current = matching_task(&name, cfg)?;
            super::atomic(&base.join("task-owner.xml"), &current)
        },
        backup.as_deref(),
        |xml| {
            restore_task(
                &name,
                xml,
                &existing.expect("backup requires old config").executable,
            )
        },
    )
}
#[cfg(windows)]
pub fn set_enabled(enabled: bool, base: &Path) -> Result<(), String> {
    let name = task_name();
    owned_task(&name, &stored_config(base)?, base)?;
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
        owned_task(&name, &stored_config(base)?, base)?;
        checked(Command::new("schtasks.exe").args(["/Delete", "/TN", &name, "/F"]))?;
    }
    match std::fs::remove_file(base.join("task-owner.xml")) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(format!("Unable to remove task ownership snapshot: {e}")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(windows))]
    #[test]
    fn escapes_systemd_special_characters() {
        let out = quote_systemd(Path::new("/tmp/a b%$\\\"c")).unwrap();
        assert_eq!(out, "\"/tmp/a b%%$$\\\\\\\"c\"");
    }

    #[test]
    fn task_action_validation_rejects_foreign_and_multiple_actions() {
        let xml = r#"<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions Context="Author"><Exec><Command>C:\tools\radar-cve.exe</Command><Arguments>scheduled-run</Arguments></Exec></Actions></Task>"#;
        assert!(task_action_matches(
            xml,
            Path::new(r"c:\tools\radar-cve.exe")
        ));
        assert!(task_action_matches(
            &xml.replace(
                r"C:\tools\radar-cve.exe",
                r#"&quot;C:\tools\radar-cve.exe&quot;"#
            ),
            Path::new(r"C:\tools\radar-cve.exe")
        ));
        assert!(!task_action_matches(xml, Path::new(r"C:\other.exe")));
        assert!(!task_action_matches(
            &xml.replace("scheduled-run", "other"),
            Path::new(r"C:\tools\radar-cve.exe")
        ));
        assert!(!task_action_matches(
            &xml.replace(
                "</Actions>",
                "<Exec><Command>other</Command></Exec></Actions>"
            ),
            Path::new(r"C:\tools\radar-cve.exe")
        ));
        assert!(!task_action_matches(
            "not xml",
            Path::new(r"C:\tools\radar-cve.exe")
        ));
    }

    #[test]
    fn task_definition_detects_metadata_changes_but_allows_enable_toggle() {
        let xml = r#"<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Triggers><CalendarTrigger><StartBoundary>2026-01-01T09:00:00</StartBoundary></CalendarTrigger></Triggers><Principals><Principal id="Author"><UserId>user-a</UserId></Principal></Principals><Settings><Enabled>true</Enabled></Settings><Actions Context="Author"><Exec><Command>C:\tools\radar-cve.exe</Command><Arguments>scheduled-run</Arguments></Exec></Actions></Task>"#;
        let original = task_definition(xml, true).unwrap();
        assert_eq!(
            original,
            task_definition(&xml.replace("<Enabled>true", "<Enabled>false"), true).unwrap()
        );
        assert_ne!(
            original,
            task_definition(&xml.replace("09:00:00", "10:00:00"), true).unwrap()
        );
        assert_ne!(
            original,
            task_definition(&xml.replace("user-a", "user-b"), true).unwrap()
        );
        assert_ne!(
            original,
            task_definition(&xml.replace("scheduled-run", "other"), true).unwrap()
        );
        assert_ne!(
            task_definition(xml, false).unwrap(),
            task_definition(&xml.replace("<Enabled>true", "<Enabled>false"), false).unwrap()
        );
        assert!(task_definition("not xml", true).is_err());
    }

    #[test]
    fn failed_update_restores_snapshot_and_reports_restore_failure() {
        let state = std::cell::RefCell::new(b"original".to_vec());
        let result = update_or_restore(
            || {
                *state.borrow_mut() = b"changed".to_vec();
                Err("injected update failure".into())
            },
            Some(b"original"),
            |backup| {
                *state.borrow_mut() = backup.to_vec();
                Ok(())
            },
        );
        assert_eq!(result.unwrap_err(), "injected update failure");
        assert_eq!(*state.borrow(), b"original");
        let result = update_or_restore(
            || Err("update failed".into()),
            Some(b"original"),
            |_| Err("restore failed".into()),
        );
        let error = result.unwrap_err();
        assert!(error.contains("update failed") && error.contains("restore failed"));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "creates a temporary Task Scheduler entry"]
    fn windows_real_task_recovers_after_injected_update_failure() {
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = Command::new("schtasks.exe")
                    .args(["/Delete", "/TN", &self.0, "/F"])
                    .output();
            }
        }
        let name = format!("radar-cve-rollback-test-{}", std::process::id());
        assert!(!task_exists(&name), "temporary task name is already in use");
        let exe = std::env::current_exe().unwrap();
        let action = format!("\"{}\" scheduled-run", exe.display());
        let create = |time: &str, overwrite: bool| {
            let mut command = Command::new("schtasks.exe");
            command.args([
                "/Create", "/TN", &name, "/TR", &action, "/SC", "DAILY", "/ST", time, "/IT",
            ]);
            if overwrite {
                command.arg("/F");
            }
            checked(&mut command).map(|_| ())
        };
        create("22:40", false).expect("create temporary task");
        let _cleanup = Cleanup(name.clone());
        let backup = task_xml(&name).expect("export original task");
        assert!(xml_text(&backup).unwrap().contains("T22:40:00"));
        let original = task_definition(&xml_text(&backup).unwrap(), true).unwrap();
        let result = update_or_restore(
            || {
                create("22:41", true)?;
                let changed = xml_text(&task_xml(&name)?)?;
                assert!(changed.contains("T22:41:00"));
                assert_ne!(task_definition(&changed, true)?, original);
                Err("injected post-update failure".into())
            },
            Some(&backup),
            |xml| restore_task(&name, xml, &exe),
        );
        assert_eq!(result.unwrap_err(), "injected post-update failure");
        let restored = xml_text(&task_xml(&name).expect("export restored task")).unwrap();
        assert!(restored.contains("T22:40:00"));
        assert!(task_action_matches(&restored, &exe));
        assert_eq!(task_definition(&restored, true).unwrap(), original);
    }
}
