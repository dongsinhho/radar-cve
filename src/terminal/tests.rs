use super::*;
use crate::Item;

pub(super) fn fixture() -> Report {
    let mut report = Report {
        schema_version: 1,
        timestamp_unix: 0,
        scope: "projects".into(),
        scan_roots: vec![],
        root_only: false,
        preview: false,
        status: "complete".into(),
        inventory: vec![],
        findings: vec![],
        excluded: 0,
        cache_dirs_pruned: 0,
        skipped: vec![],
        errors: vec![],
    };
    for (i, (eco, version, level)) in [
        ("npm", "1.0.0", "CRITICAL"),
        ("npm", "2.0.0", "HIGH"),
        ("npm", "1.0.0", "MEDIUM"),
        ("PyPI", "1.0.0", "UNKNOWN"),
    ]
    .into_iter()
    .enumerate()
    {
        let key = Key {
            ecosystem: eco.into(),
            name: "demo".into(),
            version: version.into(),
        };
        let origins = vec![format!("app/{eco}/lockfile")];
        if i != 2 {
            report.inventory.push(Item {
                package: key.clone(),
                origins: origins.clone(),
                evidence: vec![],
            });
        }
        report.findings.push(Finding {
            package: key,
            origins,
            severity: level.into(),
            severity_evidence: vec![],
            evidence: vec!["locked".into()],
            advisory: format!("DEMO-{i}"),
            aliases: vec![format!("CVE-2000-000{i}")],
            suggested_version: (i == 0 || i == 2).then(|| "3.0.0".into()),
            fix_boundaries: vec![],
            note: String::new(),
        });
    }
    report
}

#[test]
fn grouped_rows_preserve_versions_ecosystems_and_all_aliases() {
    let report = fixture();
    let grouped = rows(&report);
    assert_eq!(grouped.len(), 3);
    assert_eq!(grouped[0].findings[0].severity, "CRITICAL");
    assert_eq!(grouped[0].candidate(), Some("3.0.0"));
    assert_eq!(grouped[1].candidate(), None);
    let text = detail(&grouped[0]).join("\n");
    assert!(text.contains("CVE-2000-0000") && text.contains("DEMO-2"));
    assert_eq!(text.matches("app/npm/lockfile").count(), 1);
    let mut output = vec![];
    header(&mut output, &report, Severity::All, grouped.len()).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(
        text.contains("4 findings") && text.contains("3 affected / 3 eligible package versions")
    );
    assert!(text.contains("1 UNKNOWN") && text.contains("1 CRITICAL"));
}

#[test]
fn incomplete_empty_result_is_never_presented_as_clean() {
    let mut report = fixture();
    report.findings.clear();
    report.status = "incomplete".into();
    let mut out = vec![];
    header(&mut out, &report, Severity::High, 0).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("SCAN INCOMPLETE"));
    assert!(text.contains("High or higher"));
    assert!(!text.contains("No matching findings"));
}

#[test]
fn narrow_and_wide_tables_escape_controls_and_fit() {
    let mut report = fixture();
    report.findings[0].package.name = "long名\u{1b}[2J\n\u{202e}".repeat(15);
    let grouped = rows(&report);
    let rows = grouped.iter().collect::<Vec<_>>();
    for width in [32, 48, 64, 80, 120] {
        let mut output = anstream::AutoStream::never(Vec::new());
        table(&mut output, &rows, 0, width).unwrap();
        let text = String::from_utf8(output.into_inner()).unwrap();
        assert!(!text.contains('\x1b') && !text.contains('\u{202e}'));
        assert!(
            text.lines().all(|line| line.width() <= width),
            "{width}: {text}"
        );
        assert!(text.contains("1.0.0") && text.contains("3.0.0"));
    }
    assert_eq!(safe("D:\\dự án\\app\n\x1b"), "D:\\dự án\\app\\n\\u{1b}");
}
