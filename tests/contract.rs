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
fn preview_v1_json_contract_and_stdout_are_stable() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("package-lock.json"), r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/sample":{"version":"1.2.3","resolved":"https://registry.npmjs.org/sample/-/sample-1.2.3.tgz"}}}"#).unwrap();
    let output = Command::new(executable())
        .arg("scan")
        .arg(dir.path())
        .args(["--preview", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["scope"], "projects");
    assert_eq!(report["status"], "preview");
    assert_eq!(report["preview"], true);
    assert!(report["timestamp_unix"].as_u64().unwrap() > 0);
    assert_eq!(report["scan_roots"].as_array().unwrap().len(), 1);
    assert_eq!(report["inventory"][0]["package"]["ecosystem"], "npm");
    assert_eq!(report["inventory"][0]["package"]["name"], "sample");
    assert_eq!(report["inventory"][0]["package"]["version"], "1.2.3");
    assert_eq!(report["inventory"][0]["evidence"][0], "locked");
    assert!(report["inventory"][0]["origins"].is_array());
    assert!(report["findings"].as_array().unwrap().is_empty());
    assert_eq!(report["excluded"], 0);
    assert!(report["skipped"].as_array().unwrap().is_empty());
    assert!(report["errors"].as_array().unwrap().is_empty());
}

#[test]
fn incompatible_scope_arguments_are_rejected() {
    let output = Command::new(executable())
        .args(["scan", ".", "--all", "--preview"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
}

#[test]
fn incomplete_json_keeps_schema_and_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(executable())
        .arg("scan")
        .arg(dir.path().join("missing"))
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["status"], "incomplete");
    assert_eq!(report["preview"], false);
    for field in ["inventory", "findings", "skipped", "errors", "scan_roots"] {
        assert!(report[field].is_array(), "{field} must be an array");
    }
    assert!(!report["errors"].as_array().unwrap().is_empty());
    assert!(report["excluded"].is_u64());
}
