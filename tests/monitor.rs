#![cfg(unix)]
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

fn executable(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn install_monitor_retry_resolve_and_uninstall_with_fake_desktop() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bin = root.join("bin");
    let config_home = root.join("config");
    let project = root.join("project");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&project).unwrap();
    let notification_log = root.join("notifications");
    let systemctl_log = root.join("systemctl");
    let input = root.join("report.json");
    executable(
        &bin.join("systemctl"),
        "#!/bin/sh\necho \"$*\" >> \"$RADAR_TEST_SYSTEMCTL\"\nexit 0\n",
    );
    executable(
        &bin.join("notify-send"),
        "#!/bin/sh\necho attempt >> \"$RADAR_TEST_NOTICES\"\n[ \"$RADAR_TEST_NOTIFY_FAIL\" != 1 ]\n",
    );
    let scanner = bin.join("fake-scan");
    executable(
        &scanner,
        "#!/bin/sh\ncat \"$RADAR_TEST_REPORT\"\nexit \"$RADAR_TEST_SCAN_EXIT\"\n",
    );
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run = |args: &[&str], fail: bool, code: &str| {
        Command::new(env!("CARGO_BIN_EXE_radar-cve"))
            .args(args)
            .env("HOME", root)
            .env("XDG_CONFIG_HOME", &config_home)
            .env("PATH", &path)
            .env("RADAR_TEST_SYSTEMCTL", &systemctl_log)
            .env("RADAR_TEST_NOTICES", &notification_log)
            .env("RADAR_TEST_REPORT", &input)
            .env("RADAR_TEST_SCAN_EXIT", code)
            .env("RADAR_TEST_NOTIFY_FAIL", if fail { "1" } else { "0" })
            .output()
            .unwrap()
    };
    let args = [
        "install",
        "--daily",
        "--at",
        "09:00",
        "--path",
        project.to_str().unwrap(),
        "--ack-network",
    ];
    for _ in 0..2 {
        let result = run(&args, false, "0");
        assert!(result.status.success(), "{:?}", result);
    }
    let cfg = config_home.join("radar-cve/config.toml");
    let mut value: toml::Value = fs::read_to_string(&cfg).unwrap().parse().unwrap();
    value["executable"] = toml::Value::String(scanner.to_str().unwrap().to_string());
    fs::write(&cfg, toml::to_string(&value).unwrap()).unwrap();
    let affected = r#"{"status":"complete","findings":[{"package":{"ecosystem":"npm","name":"sample","version":"1.0.0"},"advisory":"GHSA-demo","aliases":["CVE-2020-0001"],"severity":"HIGH"}]}"#;
    fs::write(&input, affected).unwrap();
    assert_eq!(run(&["scheduled-run"], true, "1").status.code(), Some(2));
    assert!(run(&["scheduled-run"], false, "1").status.success());
    assert!(run(&["scheduled-run"], false, "1").status.success());
    assert_eq!(
        fs::read_to_string(&notification_log)
            .unwrap()
            .lines()
            .count(),
        2
    );
    fs::write(&input, r#"{"status":"incomplete","findings":[]}"#).unwrap();
    assert_eq!(run(&["scheduled-run"], false, "2").status.code(), Some(2));
    fs::write(&input, affected).unwrap();
    assert!(run(&["scheduled-run"], false, "1").status.success());
    assert_eq!(
        fs::read_to_string(&notification_log)
            .unwrap()
            .lines()
            .count(),
        3
    );
    fs::write(&input, r#"{"status":"complete","findings":[]}"#).unwrap();
    assert!(run(&["scheduled-run"], false, "0").status.success());
    fs::write(&input, affected).unwrap();
    assert!(run(&["scheduled-run"], false, "1").status.success());
    assert_eq!(
        fs::read_to_string(&notification_log)
            .unwrap()
            .lines()
            .count(),
        4
    );
    for args in [
        &["status"][..],
        &["schedule", "disable"],
        &["schedule", "enable"],
        &["report"],
        &["uninstall", "--purge"],
    ] {
        let result = run(args, false, "0");
        assert!(result.status.success(), "{:?}", result);
    }
    assert!(!cfg.exists());
    assert!(!config_home.join("systemd/user/radar-cve.timer").exists());
}
