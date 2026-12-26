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
fn project_mcp_and_overlapping_roots_respect_privacy() {
    let root = std::env::temp_dir().join(format!("radar-m2-{}", std::process::id()));
    let child = root.join("child");
    fs::create_dir_all(&child).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        symlink(&root, child.join("loop")).unwrap();
        fs::create_dir_all(root.join("blocked")).unwrap();
        fs::set_permissions(root.join("blocked"), fs::Permissions::from_mode(0o0)).unwrap();
    }
    fs::write(child.join(".mcp.json"),r#"{"mcpServers":{"one":{"command":"npx","args":["-y","@example/server@1.2.3"],"env":{"TOKEN":"super-secret"}},"two":{"command":"uvx","args":["Example_Pkg==2.1"]},"three":{"url":"https://private.test/token"},"four":{"command":"npx","args":["latest-package"]},"five":{"command":"npx","args":["/secret/path@1.0.0"]},"six":{"command":"uvx","args":["/secret/path==2.0"]}}}"#).unwrap();
    let output = Command::new(executable())
        .args([
            "scan",
            root.to_str().unwrap(),
            child.to_str().unwrap(),
            "--only",
            "mcp",
            "--preview",
            "--json",
            "--include-unknown-source",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let packages = report["inventory"].as_array().unwrap();
    assert_eq!(packages.len(), 2);
    assert!(
        packages
            .iter()
            .any(|v| v["package"]["name"] == "@example/server")
    );
    assert!(
        packages
            .iter()
            .any(|v| v["package"]["name"] == "example-pkg")
    );
    assert_eq!(report["skipped"].as_array().unwrap().len(), 2);
    let all = String::from_utf8_lossy(&output.stdout);
    assert!(!all.contains("super-secret"));
    assert!(!all.contains("private.test"));
    assert!(!all.contains("/secret/path"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let blocked = root.join("blocked");
        if fs::read_dir(&blocked).is_err() {
            assert!(!report["errors"].as_array().unwrap().is_empty());
        }
        fs::set_permissions(blocked, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn traversal_limits_produce_incomplete_status() {
    let root = std::env::temp_dir().join(format!("radar-limit-{}", std::process::id()));
    fs::create_dir_all(root.join("a/b/c")).unwrap();
    fs::write(root.join("a/b/c/requirements.txt"), "demo==1.2.3\n").unwrap();
    let output = Command::new(executable())
        .args([
            "scan",
            root.to_str().unwrap(),
            "--preview",
            "--json",
            "--max-depth",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["status"], "incomplete");
    assert!(
        value["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap().contains("depth limit"))
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn all_scans_fixed_volumes_with_a_bounded_budget() {
    let root = std::env::temp_dir().join(format!("radar-empty-home-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let output = Command::new(executable())
        .args([
            "scan",
            "--all",
            "--only",
            "cargo",
            "--preview",
            "--json",
            "--max-entries",
            "1",
            "--max-depth",
            "1",
        ])
        .env("HOME", &root)
        .env("USERPROFILE", &root)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["scope"], "all");
    assert_eq!(value["status"], "incomplete");
    assert!(!value["errors"].as_array().unwrap().is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn broad_scan_reports_budget_and_can_prune_an_explicit_exclusion() {
    let root = tempfile::tempdir().unwrap();
    let cache = root.path().join("cache");
    fs::create_dir(&cache).unwrap();
    for i in 0..512 {
        fs::write(cache.join(format!("generated-{i}")), "").unwrap();
    }
    fs::write(root.path().join("requirements.txt"), "demo==1.2.3").unwrap();
    let run = |extra: &[&str]| {
        let output = Command::new(executable())
            .arg("scan")
            .arg(root.path())
            .args([
                "--preview",
                "--json",
                "--max-entries",
                "10",
                "--include-unknown-source",
            ])
            .args(extra)
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.code(), report)
    };
    let (code, limited) = run(&[]);
    assert_eq!(code, Some(2));
    assert_eq!(limited["status"], "incomplete");
    assert_eq!(
        limited["errors"],
        serde_json::json!([format!(
            "{}: traversal entry limit reached (budget: 10 entries per root)",
            root.path().display()
        )])
    );
    let (code, pruned) = run(&["--exclude-dir", "cache"]);
    assert_eq!(code, Some(0));
    assert_eq!(pruned["status"], "preview");
    assert_eq!(pruned["inventory"][0]["package"]["name"], "demo");
}

#[test]
fn poetry_source_provenance_controls_preview_eligibility() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("poetry.lock"),
        include_str!("fixtures/poetry-v2.1.lock"),
    )
    .unwrap();
    for (extra, expected) in [
        (&[][..], vec!["public-demo"]),
        (
            &["--include-unknown-source"][..],
            vec!["public-demo", "unknown-demo"],
        ),
    ] {
        let output = Command::new(executable())
            .arg("scan")
            .arg(root.path())
            .args(["--preview", "--json", "--only", "pip"])
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let mut names: Vec<_> = report["inventory"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["package"]["name"].as_str().unwrap())
            .collect();
        assert!(
            report["inventory"]
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["evidence"] == serde_json::json!(["locked"]))
        );
        names.sort_unstable();
        assert_eq!(names, expected);
        assert!(report["skipped"].as_array().unwrap().iter().any(|entry| {
            entry
                .as_str()
                .unwrap()
                .ends_with("Poetry package uses unsupported source")
        }));
        assert!(
            !String::from_utf8(output.stdout)
                .unwrap()
                .contains("private.invalid")
        );
    }
}

#[test]
fn unsupported_dependency_metadata_is_reported_as_incomplete() {
    let root = tempfile::tempdir().unwrap();
    for (file, contents) in [
        ("yarn.lock", "__metadata:\n  version: 8\n"),
        ("bun.lockb", "synthetic binary lockfile placeholder"),
        (
            "requirements.txt",
            "demo==1.0; python_version > '3.9'\n-e ./src\n",
        ),
        (
            "package-lock.json",
            r#"{"lockfileVersion":3,"packages":{"node_modules/demo":{"link":true,"resolved":"../demo"}}}"#,
        ),
        (
            "go.mod",
            "module example.invalid/app\nrequire example.invalid/dep v1.2.3\nreplace example.invalid/dep => ./dep\n",
        ),
    ] {
        fs::write(root.path().join(file), contents).unwrap();
    }
    let output = Command::new(executable())
        .arg("scan")
        .arg(root.path())
        .args(["--preview", "--json", "--include-unknown-source"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "incomplete");
    assert_eq!(report["inventory"], serde_json::json!([]));
    for (field, files) in [
        ("errors", &["yarn.lock", "bun.lockb"][..]),
        (
            "skipped",
            &["requirements.txt", "package-lock.json", "go.mod"][..],
        ),
    ] {
        let diagnostics = report[field].as_array().unwrap();
        for file in files {
            assert!(
                diagnostics
                    .iter()
                    .any(|entry| entry.as_str().unwrap().contains(file)),
                "missing {field} diagnostic for {file}: {diagnostics:?}"
            );
        }
    }
}
