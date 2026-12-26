use clap::{Parser, Subcommand, ValueEnum};
use globset::{Glob, GlobSet, GlobSetBuilder};
use model::{Inventory, Key};
use serde::Serialize;
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf, process::ExitCode};

mod discovery;
mod global;
mod lockfiles;
mod mcp;
mod model;
mod monitor;
mod osv;
mod terminal;
mod volumes;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Install a per-user scheduled scan.
    Install(monitor::InstallArgs),
    /// Show schedule and last scan status.
    Status,
    /// Enable or disable the schedule.
    Schedule {
        #[command(subcommand)]
        action: monitor::ScheduleCommand,
    },
    /// Remove the schedule. Use --purge to remove saved settings and reports.
    Uninstall {
        #[arg(long)]
        purge: bool,
    },
    /// Print the last scheduled scan report.
    Report,
    /// Display a test notification.
    TestNotification,
    /// Run one scheduled scan.
    #[command(hide = true)]
    ScheduledRun,
    /// Inspect dependencies and query OSV. Package names and versions are sent to api.osv.dev.
    Scan {
        /// Project directories. Without paths, inspect supported global locations.
        #[arg(conflicts_with = "all")]
        paths: Vec<PathBuf>,
        /// Search eligible fixed local volumes as well as global tools.
        #[arg(long)]
        all: bool,
        /// Maximum traversal depth per root.
        #[arg(long, default_value_t = 32, value_parser = clap::value_parser!(u16).range(1..=256))]
        max_depth: u16,
        /// Override automatic limits with a strict per-root entry count (1 to 5000000).
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=5_000_000))]
        max_entries: Option<u32>,
        /// Inspect only files directly inside the supplied project directories.
        #[arg(long, requires = "paths", conflicts_with_all = ["all", "max_depth", "include_caches"])]
        root_only: bool,
        /// Descend into known package caches during directory traversal.
        #[arg(long)]
        include_caches: bool,
        /// List inventory without making any requests.
        #[arg(long)]
        preview: bool,
        /// Output JSON.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        display: terminal::Options,
        /// Comma-separated ecosystems: npm,pip,go,cargo,mcp.
        #[arg(long, value_delimiter = ',')]
        only: Vec<Ecosystem>,
        /// Exclude names using glob patterns. May be repeated.
        #[arg(long)]
        exclude_package: Vec<String>,
        /// Exclude project paths or directory names using glob patterns.
        #[arg(long)]
        exclude_dir: Vec<String>,
        /// Include packages whose registry origin is unknown in OSV requests.
        #[arg(long)]
        include_unknown_source: bool,
        /// Keep findings with this severity or higher, including unknown severity.
        #[arg(long, default_value = "all")]
        severity: Severity,
    },
}
#[derive(Clone, Copy, Debug, ValueEnum)]
enum Ecosystem {
    Npm,
    Pip,
    Go,
    Cargo,
    Mcp,
}
impl Ecosystem {
    fn name(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pip => "PyPI",
            Self::Go => "Go",
            Self::Cargo => "crates.io",
            Self::Mcp => "MCP",
        }
    }
}
#[derive(Clone, Copy, Debug, ValueEnum)]
enum Severity {
    All,
    Low,
    Medium,
    High,
    Critical,
}
impl Severity {
    fn rank(self) -> u8 {
        match self {
            Self::All => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }
}
#[derive(Serialize)]
struct Item {
    package: Key,
    origins: Vec<String>,
    evidence: Vec<String>,
}
#[derive(Serialize)]
struct Finding {
    package: Key,
    origins: Vec<String>,
    evidence: Vec<String>,
    advisory: String,
    aliases: Vec<String>,
    severity: String,
    severity_evidence: Vec<String>,
    fix_boundaries: Vec<String>,
    suggested_version: Option<String>,
    note: String,
}
#[derive(Serialize)]
struct Report {
    schema_version: u8,
    timestamp_unix: u64,
    scope: String,
    scan_roots: Vec<String>,
    root_only: bool,
    preview: bool,
    status: String,
    inventory: Vec<Item>,
    findings: Vec<Finding>,
    excluded: usize,
    cache_dirs_pruned: usize,
    skipped: Vec<String>,
    errors: Vec<String>,
}
fn evidence(origins: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    for origin in origins {
        let name = std::path::Path::new(origin)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let kind = match name {
            "go.mod" | "requirements.txt" => "declared",
            "package-lock.json" | "Cargo.lock" | "pnpm-lock.yaml" | "yarn.lock" | "bun.lock"
            | "uv.lock" | "poetry.lock" => "locked",
            ".mcp.json"
            | "mcp.json"
            | "claude_desktop_config.json"
            | "config.toml"
            | ".claude.json" => "declared",
            _ => "installed",
        }
        .to_string();
        if !result.contains(&kind) {
            result.push(kind);
        }
    }
    result
}
fn patterns(patterns: &[String]) -> Result<GlobSet, String> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        b.add(Glob::new(p).map_err(|e| e.to_string())?);
    }
    b.build().map_err(|e| e.to_string())
}
fn severity(detail: &Value) -> (String, Vec<String>) {
    let declared = detail
        .pointer("/database_specific/severity")
        .and_then(Value::as_str)
        .unwrap_or("UNKNOWN")
        .to_ascii_uppercase();
    let mut evidence = Vec::new();
    let mut best = severity_rank(&declared).unwrap_or(0);
    if severity_rank(&declared).is_some() {
        evidence.push(format!("database_specific: {declared}"));
    }
    if let Some(items) = detail.get("severity").and_then(Value::as_array) {
        for item in items {
            let Some(vector) = item.get("score").and_then(Value::as_str) else {
                continue;
            };
            if item.get("type").and_then(Value::as_str) != Some("CVSS_V3") {
                continue;
            }
            let metrics: Vec<_> = vector
                .split('/')
                .skip(1)
                .filter_map(|part| part.split_once(':').map(|(k, _)| k))
                .collect();
            let required = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];
            if metrics.len() != 8
                || !required
                    .iter()
                    .all(|m| metrics.iter().filter(|x| *x == m).count() == 1)
            {
                continue;
            }
            if let Ok(base) = vector.parse::<cvss::v3::Base>() {
                let score = base.score().value();
                let rank = if score >= 9.0 {
                    4
                } else if score >= 7.0 {
                    3
                } else if score >= 4.0 {
                    2
                } else {
                    1
                };
                best = best.max(rank);
                evidence.push(format!("CVSS {score:.1}: {vector}"));
            }
        }
    }
    let severity = match best {
        4 => "CRITICAL",
        3 => "HIGH",
        2 => "MEDIUM",
        1 => "LOW",
        _ => "UNKNOWN",
    };
    (severity.to_string(), evidence)
}
fn severity_rank(s: &str) -> Option<u8> {
    match s {
        "LOW" => Some(1),
        "MODERATE" | "MEDIUM" => Some(2),
        "HIGH" => Some(3),
        "CRITICAL" => Some(4),
        _ => None,
    }
}
fn boundaries(detail: &Value, key: &Key) -> Vec<String> {
    let mut versions = Vec::new();
    if let Some(affected) = detail.get("affected").and_then(Value::as_array) {
        for entry in affected {
            if entry.pointer("/package/ecosystem").and_then(Value::as_str) != Some(&key.ecosystem)
                || entry.pointer("/package/name").and_then(Value::as_str) != Some(&key.name)
            {
                continue;
            }
            if let Some(ranges) = entry.get("ranges").and_then(Value::as_array) {
                for range in ranges {
                    if let Some(events) = range.get("events").and_then(Value::as_array) {
                        for event in events {
                            if let Some(v) = event.get("fixed").and_then(Value::as_str)
                                && !versions.contains(&v.to_string())
                            {
                                versions.push(v.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    versions.sort();
    versions
}
fn upgrade_candidates(key: &Key, candidates: &[String]) -> Vec<String> {
    if key.ecosystem == "PyPI" {
        let Ok(current) = key.version.parse::<pep440_rs::Version>() else {
            return Vec::new();
        };
        let mut versions: Vec<_> = candidates
            .iter()
            .filter_map(|v| v.parse::<pep440_rs::Version>().ok())
            .filter(|v| v > &current && v.is_stable() && !v.is_local())
            .collect();
        versions.sort();
        versions.dedup();
        versions.into_iter().map(|v| v.to_string()).collect()
    } else {
        let Ok(current) = semver::Version::parse(&key.version) else {
            return Vec::new();
        };
        let mut versions: Vec<_> = candidates
            .iter()
            .filter_map(|v| semver::Version::parse(v.trim_start_matches('v')).ok())
            .filter(|v| v > &current && v.pre.is_empty())
            .collect();
        versions.sort();
        versions.dedup();
        versions.into_iter().map(|v| v.to_string()).collect()
    }
}
fn deduplicate_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut merged: Vec<Finding> = Vec::new();
    for item in findings {
        if let Some(existing) = merged.iter_mut().find(|f| {
            f.package == item.package
                && (f.advisory == item.advisory
                    || f.aliases.contains(&item.advisory)
                    || item.aliases.contains(&f.advisory)
                    || item.aliases.iter().any(|a| f.aliases.contains(a)))
        }) {
            if severity_rank(&item.severity).unwrap_or(0)
                > severity_rank(&existing.severity).unwrap_or(0)
            {
                existing.severity = item.severity;
            }
            for alias in item
                .aliases
                .into_iter()
                .chain(std::iter::once(item.advisory))
            {
                if alias != existing.advisory && !existing.aliases.contains(&alias) {
                    existing.aliases.push(alias);
                }
            }
            for boundary in item.fix_boundaries {
                if !existing.fix_boundaries.contains(&boundary) {
                    existing.fix_boundaries.push(boundary);
                }
            }
            for evidence in item.severity_evidence {
                if !existing.severity_evidence.contains(&evidence) {
                    existing.severity_evidence.push(evidence);
                }
            }
        } else {
            merged.push(item);
        }
    }
    merged
}
fn filter_inventory(
    inv: &mut Inventory,
    only: &[Ecosystem],
    filter: &GlobSet,
    include_unknown_source: bool,
) -> usize {
    let mut excluded = 0;
    inv.packages.retain(|key, _| {
        let allowed = (only.is_empty()
            || only.iter().any(|e| {
                e.name() == key.ecosystem || (e.name() == "MCP" && inv.mcp_keys.contains(key))
            }))
            && !filter.is_match(&key.name)
            && !inv
                .aliases
                .get(key)
                .is_some_and(|aliases| aliases.iter().any(|name| filter.is_match(name)));
        if !allowed {
            excluded += 1;
        }
        allowed
    });
    if !include_unknown_source {
        inv.packages.retain(|key, _| {
            if inv.unknown_sources.contains(key) {
                inv.skipped.push(format!(
                    "{} {} {}: unknown registry source",
                    key.ecosystem, key.name, key.version
                ));
                false
            } else {
                true
            }
        });
    }
    excluded
}
fn analyze(
    inv: &mut Inventory,
    keys: &[Key],
    minimum: Severity,
    provider: &osv::Provider,
    progress: &terminal::Progress,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut cache = BTreeMap::new();
    let mut processed = 0;
    const BATCH: usize = 200;
    for chunk in keys.chunks(BATCH) {
        if keys.len() <= BATCH {
            progress.waiting("OSV 1/3  Checking packages");
        } else {
            progress.update("OSV packages", processed, keys.len());
        }
        let mut rows = BTreeMap::new();
        if let Err(e) = provider.query(chunk, &mut rows) {
            inv.errors.push(format!("OSV batch failed: {e}"));
        }
        processed += chunk.len();
        let matches = rows.values().map(|ids| ids.len()).sum();
        let mut reviewed = 0;
        for (key, ids) in rows {
            for id in ids {
                if matches == 1 {
                    progress.waiting(if keys.len() <= BATCH {
                        "OSV 2/3  Reading advisory"
                    } else {
                        "Reading advisory"
                    });
                } else {
                    progress.update(
                        if keys.len() <= BATCH {
                            "OSV 2/3  Advisories"
                        } else {
                            "Batch advisories"
                        },
                        reviewed,
                        matches,
                    );
                }
                reviewed += 1;
                let detail = cache
                    .entry(id.clone())
                    .or_insert_with(|| provider.details(&id));
                match detail {
                    Err(e) => inv.errors.push(format!("{id}: {e}")),
                    Ok(v) if v.get("withdrawn").is_some() => (),
                    Ok(v) if v.get("id").and_then(Value::as_str) != Some(id.as_str()) => {
                        inv.errors.push(format!("{id}: OSV advisory ID mismatch"))
                    }
                    Ok(v) => {
                        let (sev, severity_evidence) = severity(v);
                        if severity_rank(&sev).is_some_and(|rank| rank < minimum.rank()) {
                            continue;
                        }
                        findings.push(Finding {package:key.clone(),origins:inv.packages[&key].clone(),evidence:evidence(&inv.packages[&key]),advisory:id.clone(),aliases:v.get("aliases").and_then(Value::as_array).map(|v|v.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default(),severity:sev,severity_evidence,fix_boundaries:boundaries(v,&key),suggested_version:None,note:"Advisory boundaries only. Verify release availability and compatibility before upgrading.".into()});
                    }
                }
            }
        }
    }
    progress.update("OSV packages", processed, keys.len());
    findings = deduplicate_findings(findings);
    let mut candidates = BTreeMap::<Key, Vec<String>>::new();
    for f in &findings {
        candidates
            .entry(f.package.clone())
            .or_default()
            .extend(f.fix_boundaries.iter().cloned());
    }
    if !inv.errors.is_empty() {
        candidates.clear();
    }
    let total = candidates.len();
    for (index, (key, versions)) in candidates.into_iter().enumerate() {
        if total == 1 {
            progress.waiting("OSV 3/3  Checking upgrade");
        } else {
            progress.update("OSV 3/3  Upgrades", index, total);
        }
        for version in upgrade_candidates(&key, &versions) {
            let candidate = Key {
                version: version.clone(),
                ..key.clone()
            };
            let mut result = BTreeMap::new();
            match provider.query(std::slice::from_ref(&candidate), &mut result) {
                Ok(()) if result.get(&candidate).is_some_and(|ids| ids.is_empty()) => {
                    for f in findings.iter_mut().filter(|f| f.package == key) {
                        f.suggested_version = Some(version.clone());
                    }
                    break;
                }
                Ok(_) => (),
                Err(e) => {
                    inv.errors.push(format!("Upgrade check failed: {e}"));
                    break;
                }
            }
        }
    }
    progress.update("Upgrades", total, total);
    findings
}
struct ScopeOptions {
    paths: Vec<PathBuf>,
    traversal: discovery::Traversal,
    display: terminal::Options,
}
fn run(
    options: ScopeOptions,
    preview: bool,
    json: bool,
    only: Vec<Ecosystem>,
    exclusions: (Vec<String>, Vec<String>),
    include_unknown_source: bool,
    minimum: Severity,
) -> u8 {
    let scope = if options.traversal.full_disk {
        "all"
    } else if options.paths.is_empty() {
        "global"
    } else {
        "projects"
    }
    .to_string();
    let filter = match patterns(&exclusions.0) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Invalid exclude pattern: {e}");
            return 3;
        }
    };
    let mut inv = Inventory::default();
    let mut scan_roots: Vec<String> = options
        .paths
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    let dirs = match patterns(&exclusions.1) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Invalid directory pattern: {e}");
            return 3;
        }
    };
    let discovery_progress = terminal::Progress::start(json, inv.directories_read.clone());
    let ecosystems: Vec<_> = only.iter().map(|e| e.name()).collect();
    if options.paths.is_empty() {
        global::collect(&mut inv, &dirs, &ecosystems, options.traversal);
        if only.is_empty() || only.iter().any(|e| e.name() == "MCP") {
            mcp::global(&mut inv, &dirs);
        }
        if options.traversal.full_disk {
            match volumes::local_roots() {
                Ok(roots) => {
                    scan_roots = roots.iter().map(|p| p.display().to_string()).collect();
                    discovery::projects_bounded(
                        &roots,
                        &mut inv,
                        &dirs,
                        &ecosystems,
                        options.traversal,
                    )
                }
                Err(error) => inv.errors.push(error),
            }
        }
    } else {
        discovery::projects_bounded(
            &options.paths,
            &mut inv,
            &dirs,
            &ecosystems,
            options.traversal,
        );
    }
    let excluded = filter_inventory(&mut inv, &only, &filter, include_unknown_source);
    let keys: Vec<_> = inv.packages.keys().cloned().collect();
    drop(discovery_progress);
    let mut findings = Vec::new();
    if !preview && !keys.is_empty() {
        eprintln!("OSV receives package names, ecosystems, versions and your IP.");
        let progress = terminal::Progress::start(json, inv.directories_read.clone());
        match osv::Provider::new() {
            Err(e) => inv.errors.push(e),
            Ok(provider) => {
                findings = analyze(&mut inv, &keys, minimum, &provider, &progress);
            }
        }
    }
    findings.sort_by(|a, b| {
        severity_rank(&b.severity)
            .unwrap_or(0)
            .cmp(&severity_rank(&a.severity).unwrap_or(0))
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.advisory.cmp(&b.advisory))
    });
    inv.errors.sort();
    inv.errors.dedup();
    inv.skipped.sort();
    inv.skipped.dedup();
    let status = if inv.errors.is_empty() && inv.skipped.is_empty() {
        if preview { "preview" } else { "complete" }
    } else {
        "incomplete"
    }
    .to_string();
    let report = Report {
        schema_version: 1,
        timestamp_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        scope,
        scan_roots,
        root_only: options.traversal.root_only,
        preview,
        status,
        inventory: inv
            .packages
            .into_iter()
            .map(|(package, origins)| Item {
                package,
                evidence: evidence(&origins),
                origins,
            })
            .collect(),
        findings,
        excluded,
        cache_dirs_pruned: inv.cache_dirs_pruned,
        skipped: inv.skipped,
        errors: inv.errors,
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serializable report")
        );
    } else if let Err(error) = terminal::print(&report, minimum, options.display)
        && error.kind() != std::io::ErrorKind::BrokenPipe
    {
        eprintln!("Cannot write terminal report: {error}");
        return 2;
    }
    if !report.errors.is_empty() || !report.skipped.is_empty() {
        2
    } else if !report.findings.is_empty() {
        1
    } else {
        0
    }
}
fn main() -> ExitCode {
    let cli = Cli::try_parse();
    let cli = match cli {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 3 } else { 0 };
            let _ = e.print();
            return ExitCode::from(code);
        }
    };
    match cli.command {
        Command::Install(args) => monitor_result(monitor::install(args)),
        Command::Status => monitor_result(monitor::status()),
        Command::Schedule { action } => monitor_result(monitor::schedule(action)),
        Command::Uninstall { purge } => monitor_result(monitor::uninstall(purge)),
        Command::Report => monitor_result(monitor::report()),
        Command::TestNotification => monitor_result(monitor::test_notification()),
        Command::ScheduledRun => monitor_result(monitor::scheduled_run()),
        Command::Scan {
            paths,
            all,
            max_depth,
            max_entries,
            root_only,
            include_caches,
            preview,
            json,
            display,
            only,
            exclude_package,
            exclude_dir,
            include_unknown_source,
            severity,
        } => ExitCode::from(run(
            ScopeOptions {
                paths,
                traversal: discovery::Traversal {
                    max_entries: max_entries.map(|n| n as usize),
                    max_depth: max_depth.into(),
                    full_disk: all,
                    root_only,
                    include_caches,
                },
                display,
            },
            preview,
            json,
            only,
            (exclude_package, exclude_dir),
            include_unknown_source,
            severity,
        )),
    }
}

fn monitor_result(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", e.escape_default());
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn private_alias_and_unknown_sources_are_removed_before_query() {
        let mut inv = Inventory::default();
        inv.add_alias("npm", "public", "1.0.0", "@secret/private", "/secret-path");
        inv.add_unknown("PyPI", "private", "1.0", "/secret-path");
        inv.add("npm", "allowed", "1.0.0", "/secret-path");
        let filter = patterns(&["@secret/*".into()]).unwrap();
        assert_eq!(filter_inventory(&mut inv, &[], &filter, false), 1);
        assert_eq!(inv.packages.len(), 1);
        assert_eq!(inv.packages.keys().next().unwrap().name, "allowed");
        let payload = serde_json::to_string(&inv.packages.keys().collect::<Vec<_>>()).unwrap();
        assert!(!payload.contains("private"));
        assert!(!payload.contains("secret-path"));
    }
    #[test]
    fn severity_uses_valid_cvss_and_conservative_conflict_resolution() {
        let advisory = json!({"database_specific":{"severity":"LOW"},"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]});
        let (level, evidence) = severity(&advisory);
        assert_eq!(level, "CRITICAL");
        assert!(evidence.iter().any(|s| s.contains("9.8")));
        assert_eq!(
            severity(&json!({"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N"}]})).0,
            "UNKNOWN"
        );
    }
    #[test]
    fn pep440_and_semver_candidates_are_ordered() {
        let key = Key {
            ecosystem: "PyPI".into(),
            name: "demo".into(),
            version: "1.9".into(),
        };
        assert_eq!(
            upgrade_candidates(&key, &["1.10".into(), "2.0rc1".into(), "1.9.1".into()]),
            vec!["1.9.1", "1.10"]
        );
        let key = Key {
            ecosystem: "npm".into(),
            name: "demo".into(),
            version: "1.9.0".into(),
        };
        assert_eq!(
            upgrade_candidates(&key, &["1.10.0".into(), "1.9.1".into()]),
            vec!["1.9.1", "1.10.0"]
        );
    }
}
