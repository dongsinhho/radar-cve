use std::{fs, process::Command};

fn executable() -> String {
    let path = env!("CARGO_BIN_EXE_radar-cve");
    if cfg!(windows) && path.starts_with("/mnt/") && path.as_bytes().get(6) == Some(&b'/') {
        format!("{}:{}", &path[5..6], &path[6..])
    } else {
        path.to_string()
    }
}

#[test]
fn large_preview_fits_a_summary_with_full_details_available() {
    let dir = tempfile::tempdir().unwrap();
    let mut packages = serde_json::Map::new();
    for i in 0..100 {
        for (name, url) in [
            ("demo", "https://registry.npmjs.org/demo"),
            ("private", "file:../local"),
        ] {
            packages.insert(
                format!("node_modules/{name}-{i:03}"),
                serde_json::json!({"version":"1.0.0","resolved":url}),
            );
        }
    }
    fs::write(
        dir.path().join("package-lock.json"),
        serde_json::json!({"lockfileVersion":3,"packages":packages}).to_string(),
    )
    .unwrap();
    for i in 0..8 {
        let project = dir.path().join(format!("bad-{i}"));
        fs::create_dir(&project).unwrap();
        fs::write(project.join("Cargo.lock"), "invalid").unwrap();
    }
    let run = |args: &[&str]| {
        let output = Command::new(executable())
            .arg("scan")
            .arg(dir.path())
            .arg("--preview")
            .args(args)
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        (
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let (out, err) = run(&[]);
    assert!(out.contains("PREVIEW INCOMPLETE") && out.contains("100 eligible packages"));
    assert!(out.contains("more package versions") && !out.contains("demo-099"));
    assert!(out.contains("100 skipped") && out.contains("8 errors"));
    assert!(
        err.contains("100 x npm non-public or unknown source") && err.contains("6 more errors")
    );
    assert_eq!(err.matches("Error: ").count(), 2);
    assert!(out.lines().count() + err.lines().count() <= 22);
    assert!(!out.contains('\x1b') && !err.contains('\x1b'));
    let (out, err) = run(&["--details"]);
    assert!(out.contains("demo-099") && out.contains("package-lock.json"));
    assert!(err.contains("private-099") && err.contains("bad-7"));
    let (out, err) = run(&["-i"]);
    assert!(out.contains("PREVIEW INCOMPLETE") && err.contains("needs a terminal"));
    assert!(!out.contains("Row #"));
    let (out, err) = run(&["--json"]);
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["inventory"].as_array().unwrap().len(), 100);
    assert_eq!(report["skipped"].as_array().unwrap().len(), 100);
    assert_eq!(report["errors"].as_array().unwrap().len(), 8);
    assert!(err.is_empty());
}

#[test]
fn interactive_and_text_only_flags_cannot_pollute_json() {
    for flags in [
        ["--json", "-i"],
        ["--json", "--details"],
        ["--details", "-i"],
    ] {
        let output = Command::new(executable())
            .args(["scan", "--preview"])
            .args(flags)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3));
        assert!(output.stdout.is_empty());
    }
}

fn fixture() -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "radar-cli-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    fs::create_dir_all(&path).unwrap();
    fs::write(path.join("package-lock.json"), r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/public":{"version":"1.0.0","resolved":"https://registry.npmjs.org/public/-/public-1.0.0.tgz"},"node_modules/private-alias":{"name":"public-real","version":"1.0.0","resolved":"https://registry.npmjs.org/public-real/-/public-real-1.0.0.tgz"}}}"#).unwrap();
    path
}

#[test]
fn preview_respects_alias_exclusions_and_does_not_contact_network() {
    let dir = fixture();
    let output = Command::new(executable())
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--preview",
            "--json",
            "--exclude-package",
            "private-*",
        ])
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["status"], "preview");
    assert_eq!(value["excluded"], 1);
    assert_eq!(value["inventory"].as_array().unwrap().len(), 1);
    assert_eq!(value["inventory"][0]["package"]["name"], "public");
    assert!(output.stderr.is_empty());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn missing_directory_and_invalid_cli_have_distinct_exit_codes() {
    let dir = fixture();
    let output = Command::new(executable())
        .args(["scan", dir.join("missing").to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["status"], "incomplete");
    let output = Command::new(executable())
        .args(["scan", "--only", "unknown"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn skipped_entries_are_summarized_and_can_be_expanded() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("requirements.txt"),
        "example>=1.0\nother>=2.0\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("package-lock.json"),
        r#"{"name":"demo","lockfileVersion":3,"packages":{"node_modules/local-pkg":{"version":"1.0.0","resolved":"file:../local-pkg"}}}"#,
    )
    .unwrap();
    let run = |details: bool, json: bool| {
        let mut command = Command::new(executable());
        command.arg("scan").arg(dir.path()).arg("--preview");
        if details {
            command.arg("--show-skipped");
        }
        if json {
            command.arg("--json");
        }
        command.output().unwrap()
    };
    let compact = run(false, false);
    assert_eq!(compact.status.code(), Some(2));
    let stderr = String::from_utf8(compact.stderr).unwrap();
    assert!(stderr.contains("Skipped entries by reason:"), "{stderr}");
    assert!(
        stderr.contains("1 x unsupported requirement"),
        "missing requirements skip reason: {stderr}"
    );
    assert!(
        stderr.contains("1 x npm local-pkg has non-public or unknown source"),
        "missing npm skip reason: {stderr}"
    );
    assert!(stderr.contains("--show-skipped"), "{stderr}");
    assert!(!stderr.contains("requirements.txt"), "{stderr}");
    assert!(!stderr.contains("package-lock.json"), "{stderr}");

    let expanded = run(true, false);
    assert_eq!(expanded.status.code(), Some(2));
    let expanded_stderr = String::from_utf8(expanded.stderr).unwrap();
    assert!(
        expanded_stderr.contains("requirements.txt"),
        "{expanded_stderr}"
    );
    assert!(
        expanded_stderr.contains("package-lock.json"),
        "{expanded_stderr}"
    );

    let json_out = run(false, true);
    assert_eq!(json_out.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    let skipped = report["skipped"].as_array().unwrap();
    let mut actual: Vec<_> = skipped
        .iter()
        .map(|entry| entry.as_str().unwrap())
        .collect();
    actual.sort_unstable();
    let npm = format!(
        "{}: npm local-pkg has non-public or unknown source",
        dir.path().join("package-lock.json").display()
    );
    let python = format!(
        "{}: unsupported requirement",
        dir.path().join("requirements.txt").display()
    );
    let mut expected = [npm.as_str(), python.as_str()];
    expected.sort_unstable();
    assert_eq!(actual, expected);
}
