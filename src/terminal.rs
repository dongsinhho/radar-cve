//! Human-readable views of the same report used for JSON and scheduled scans.
use crate::{Finding, Key, Report, Severity, severity_rank};
use std::{
    collections::BTreeMap,
    io::{self, Write},
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

mod browse;
mod progress;
pub(crate) use progress::Progress;
#[cfg(test)]
mod tests;

#[derive(clap::Args, Default)]
pub struct Options {
    /// Print all package rows, advisory links, locations and diagnostics.
    #[arg(long, conflicts_with = "json")]
    details: bool,
    /// Expand sources with Enter and type to search packages, paths or CVEs.
    #[arg(short, long, conflicts_with_all = ["details", "json", "show_skipped"])]
    interactive: bool,
    /// Show individual skipped entries after the summary.
    #[arg(long)]
    show_skipped: bool,
}

struct Row<'a> {
    key: &'a Key,
    origins: &'a [String],
    evidence: &'a [String],
    findings: Vec<&'a Finding>,
}

impl Row<'_> {
    fn candidate(&self) -> Option<&str> {
        let version = self.findings.first()?.suggested_version.as_deref()?;
        self.findings
            .iter()
            .all(|f| f.suggested_version.as_deref() == Some(version))
            .then_some(version)
    }
}

// Findings are already sorted highest severity first. Keep that order when
// collapsing advisories, without mixing ecosystems or different versions.
fn rows(report: &Report) -> Vec<Row<'_>> {
    if report.preview {
        return report
            .inventory
            .iter()
            .map(|item| Row {
                key: &item.package,
                origins: &item.origins,
                evidence: &item.evidence,
                findings: vec![],
            })
            .collect();
    }
    let mut indices = BTreeMap::new();
    let mut rows = Vec::new();
    for f in &report.findings {
        let index = *indices.entry(&f.package).or_insert_with(|| {
            rows.push(Row {
                key: &f.package,
                origins: &f.origins,
                evidence: &f.evidence,
                findings: vec![],
            });
            rows.len() - 1
        });
        rows[index].findings.push(f);
    }
    rows
}

// Preserve readable paths and Unicode. Never let external text issue terminal
// commands, insert rows or override the direction of adjacent text.
fn safe(text: &str) -> String {
    let mut result = String::new();
    for c in text.chars() {
        if c.is_control()
            || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            result.extend(c.escape_default());
        } else {
            result.push(c);
        }
    }
    result
}

fn shorten(text: &str, width: usize) -> String {
    if text.width() <= width {
        return text.to_owned();
    }
    let mut left = width.saturating_sub(3);
    let mut result = String::new();
    for c in text.chars() {
        let Some(next) = left.checked_sub(c.width().unwrap_or(0)) else {
            break;
        };
        left = next;
        result.push(c);
    }
    result.push_str("...");
    result
}

fn cell(text: &str, width: usize) -> String {
    let mut text = shorten(&safe(text), width);
    text.push_str(&" ".repeat(width.saturating_sub(text.width())));
    text
}

fn count(n: usize, label: &str) -> String {
    format!("{n} {label}{}", if n == 1 { "" } else { "s" })
}

fn tone(severity: &str) -> &'static str {
    match severity {
        "CRITICAL" => "\x1b[1;91m",
        "HIGH" => "\x1b[1;31m",
        "MEDIUM" => "\x1b[33m",
        "LOW" => "\x1b[36m",
        _ => "\x1b[35m",
    }
}

fn header(
    out: &mut impl Write,
    report: &Report,
    minimum: Severity,
    affected: usize,
) -> io::Result<()> {
    let incomplete = report.status == "incomplete";
    let status = match (report.preview, incomplete, report.findings.is_empty()) {
        (true, true, _) => "\x1b[1;33mPREVIEW INCOMPLETE",
        (true, false, _) => "\x1b[1;36mPREVIEW",
        (_, true, _) => "\x1b[1;33mSCAN INCOMPLETE",
        (_, _, false) => "\x1b[1;31mFINDINGS",
        _ if report.inventory.is_empty() => "\x1b[1mEMPTY",
        _ => "\x1b[1;32mCOMPLETE",
    };
    let scope = if report.root_only {
        "direct files only"
    } else {
        &report.scope
    };
    writeln!(out, "\x1b[1mradar-cve\x1b[0m / {scope}   {status}\x1b[0m")?;
    let mut counts = vec![if affected > 0 && !report.preview {
        format!(
            "{affected} affected / {}",
            count(report.inventory.len(), "eligible package version")
        )
    } else {
        count(report.inventory.len(), "eligible package")
    }];
    for (n, label) in [
        (report.excluded, "excluded"),
        (report.skipped.len(), "skipped"),
    ] {
        if n > 0 {
            counts.push(format!("{n} {label}"));
        }
    }
    if !report.errors.is_empty() {
        counts.push(count(report.errors.len(), "error"));
    }
    if report.cache_dirs_pruned > 0 {
        counts.push(format!(
            "{} omitted",
            count(report.cache_dirs_pruned, "cache")
        ));
    }
    writeln!(out, "{}", counts.join("  |  "))?;
    if report.preview {
        writeln!(out, "Local preview. No vulnerability lookup.")?;
    } else if !matches!(minimum, Severity::All) {
        writeln!(out, "Severity: {minimum:?} or higher, plus unknown")?;
    }
    if report.inventory.is_empty() {
        writeln!(out, "No eligible packages found.")?;
    } else if report.preview {
        let mut ecosystems = BTreeMap::new();
        for i in &report.inventory {
            *ecosystems.entry(&i.package.ecosystem).or_insert(0) += 1;
        }
        if ecosystems.len() > 1 {
            writeln!(
                out,
                "{}",
                ecosystems
                    .iter()
                    .map(|(k, n)| format!("{} {n}", safe(k)))
                    .collect::<Vec<_>>()
                    .join("   ")
            )?;
        }
    } else if report.findings.is_empty() {
        writeln!(
            out,
            "{}",
            if incomplete {
                "No findings reported so far. Coverage is incomplete."
            } else {
                "No matching findings in eligible packages."
            }
        )?;
    } else {
        let mut levels = [0usize; 5];
        for f in &report.findings {
            levels[severity_rank(&f.severity).unwrap_or(0) as usize] += 1;
        }
        let mut risks = Vec::new();
        for (level, count) in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
            .into_iter()
            .zip(levels.iter().rev())
        {
            if *count > 0 {
                risks.push(format!("{}{count} {level}\x1b[0m", tone(level)));
            }
        }
        writeln!(
            out,
            "\x1b[1m{}\x1b[0m   {}",
            count(report.findings.len(), "finding"),
            risks.join("   ")
        )?;
    }
    Ok(())
}

fn table(out: &mut impl Write, rows: &[&Row<'_>], start: usize, width: usize) -> io::Result<()> {
    let Some(first) = rows.first() else {
        return Ok(());
    };
    let preview = first.findings.is_empty();
    let index = (start + rows.len()).to_string().len().max(2);
    let version = rows
        .iter()
        .map(|r| r.key.version.len())
        .max()
        .unwrap_or(0)
        .max(8);
    let candidate_width = rows
        .iter()
        .filter_map(|row| row.candidate())
        .map(str::len)
        .max()
        .unwrap_or(0)
        .max(9);
    let available =
        width.saturating_sub(index + version + if preview { 14 } else { candidate_width + 25 });
    let compact = width < 64 || available < 12;
    let name = rows
        .iter()
        .map(|r| r.key.ecosystem.len() + 1 + r.key.name.len())
        .max()
        .unwrap_or(0)
        .clamp(14, 50)
        .min(available);
    if !compact {
        let (severity, last) = if preview {
            ("", "Sources".into())
        } else {
            (
                "Max risk  ",
                format!("{:<candidate_width$}  Issues", "Candidate"),
            )
        };
        writeln!(
            out,
            "\n\x1b[1m{:>index$}  {}{:<name$}  {:<version$}  {}\x1b[0m",
            "#", severity, "Package", "Version", last
        )?;
    }
    for (offset, row) in rows.iter().enumerate() {
        let number = start + offset + 1;
        let package = format!("{}:{}", row.key.ecosystem, row.key.name);
        let current = &row.key.version;
        let risk = row.findings.first().map(|f| f.severity.as_str());
        let candidate = row.candidate().unwrap_or("Review");
        if compact {
            let version = shorten(&safe(current), width / 2);
            let name = shorten(
                &safe(&package),
                width.saturating_sub(index + 4 + version.width()),
            );
            writeln!(out, "{number:>index$}  {name}@{version}")?;
            if let Some(level) = risk {
                let action = if candidate == "Review" {
                    "Review".into()
                } else {
                    format!("-> {}", safe(candidate))
                };
                writeln!(
                    out,
                    "  {}{}\x1b[0m  {}  {}",
                    tone(level),
                    safe(level),
                    count(row.findings.len(), "issue"),
                    shorten(&action, width.saturating_sub(22))
                )?;
            } else {
                writeln!(out, "    {}", count(row.origins.len(), "source"))?;
            }
        } else {
            write!(out, "{number:>index$}  ")?;
            if let Some(level) = risk {
                write!(out, "{}{}\x1b[0m  ", tone(level), cell(level, 8))?;
            }
            write!(
                out,
                "{}  {}  ",
                cell(&package, name),
                cell(current, version)
            )?;
            if preview {
                writeln!(out, "{}", row.origins.len())?;
            } else {
                writeln!(
                    out,
                    "{}  {:>6}",
                    cell(candidate, candidate_width),
                    row.findings.len()
                )?;
            }
        }
    }
    Ok(())
}

fn detail(row: &Row<'_>) -> Vec<String> {
    let mut lines = vec![format!(
        "{}:{} @ {}  [{}]",
        safe(&row.key.ecosystem),
        safe(&row.key.name),
        safe(&row.key.version),
        safe(&row.evidence.join(", "))
    )];
    if !row.findings.is_empty() {
        lines.push(match row.candidate() {
            Some(v) => format!(
                "  Candidate: {}. Verify availability and compatibility.",
                safe(v)
            ),
            None => "  Review manually. No confirmed upgrade candidate.".into(),
        });
    }
    for path in row.origins {
        lines.push(format!("  {}", safe(path)));
    }
    for f in &row.findings {
        lines.push(format!(
            "  {}  https://osv.dev/vulnerability/{}",
            safe(&f.severity),
            safe(&f.advisory)
        ));
        for (label, values) in [
            ("Aliases", &f.aliases),
            ("Fixed boundaries", &f.fix_boundaries),
            ("Severity evidence", &f.severity_evidence),
        ] {
            if !values.is_empty() {
                lines.push(format!("    {label}: {}", safe(&values.join(", "))));
            }
        }
    }
    lines
}

fn diagnostics(
    err: &mut impl Write,
    report: &Report,
    options: &Options,
    width: usize,
) -> io::Result<()> {
    let mut traversal = false;
    let mut shown = 0;
    for error in &report.errors {
        traversal |= error.contains("traversal ") && error.contains("limit reached");
        if options.details || shown < 2 {
            let text = if options.details {
                safe(error)
            } else {
                let line = safe(error.lines().next().unwrap_or(""));
                let brief = match line.split_once(": ") {
                    Some((path, reason)) if line.width() > width - 8 => {
                        let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
                        format!("{}: {reason}", shorten(file, (width - 8) / 3))
                    }
                    _ => line,
                };
                shorten(&brief, width - 8)
            };
            writeln!(err, "\x1b[1;31mError:\x1b[0m {text}")?;
            shown += 1;
        }
    }
    if report.errors.len() > shown {
        writeln!(
            err,
            "+{}. Use --details.",
            count(report.errors.len() - shown, "more error")
        )?;
    }
    if traversal {
        writeln!(
            err,
            "Narrow the scan path or omit unrelated folders with --exclude-dir."
        )?;
    }
    if !report.skipped.is_empty() {
        if options.show_skipped || options.details {
            writeln!(err, "Skipped entries:")?;
            for entry in &report.skipped {
                writeln!(err, "  {}", safe(entry))?;
            }
        } else {
            let mut groups = BTreeMap::new();
            for entry in &report.skipped {
                let reason = entry
                    .rsplit_once(": ")
                    .map_or("Other skipped entries", |(_, reason)| reason);
                let group = if reason.starts_with("npm ")
                    && reason.ends_with(" has non-public or unknown source")
                {
                    "npm non-public or unknown source"
                } else if reason.starts_with("Cargo ")
                    && reason.ends_with(" has non-registry source")
                {
                    "Cargo non-registry source"
                } else if reason.starts_with("linked npm package ") {
                    "linked npm package"
                } else if reason.starts_with("Go local replacement for ") {
                    "Go local replacement"
                } else {
                    reason
                };
                let (count, _) = groups.entry(group).or_insert((0usize, reason));
                *count += 1;
            }
            let mut groups: Vec<_> = groups.into_iter().collect();
            groups.sort_by_key(|(_, (n, _))| std::cmp::Reverse(*n));
            let hint = "--show-skipped for all";
            writeln!(err, "\x1b[33mSkipped entries by reason:\x1b[0m  {hint}")?;
            for (group, (count, first)) in groups.iter().take(2) {
                let label = if *count == 1 { first } else { group };
                writeln!(
                    err,
                    "  {count} x {}",
                    shorten(&safe(label), width.saturating_sub(14))
                )?;
            }
            if groups.len() > 2 {
                writeln!(err, "  +{}", count(groups.len() - 2, "other reason"))?;
            }
        }
    }
    Ok(())
}

fn plain_terminal() -> bool {
    // Windows console capabilities do not depend on the Unix TERM variable.
    cfg!(unix) && std::env::var("TERM").is_ok_and(|term| term == "dumb")
}

fn dimensions() -> (usize, usize) {
    terminal_size::terminal_size().map_or((80, 24), |(w, h)| {
        ((w.0 as usize).clamp(32, 120), (h.0 as usize).clamp(10, 100))
    })
}

pub fn print(report: &Report, minimum: Severity, mut options: Options) -> io::Result<()> {
    let rows = rows(report);
    if options.interactive {
        if browse::available() {
            if !rows.is_empty() || !report.errors.is_empty() || !report.skipped.is_empty() {
                browse::run(report, &rows, minimum)?;
            }
        } else {
            eprintln!("Interactive mode needs a terminal. Showing the summary.");
            options.interactive = false;
        }
    }
    let (width, height) = dimensions();
    use io::IsTerminal;
    let mut out = if io::stdout().is_terminal() {
        anstream::stdout()
    } else {
        anstream::AutoStream::never(io::stdout())
    }
    .lock();
    let mut err = if io::stderr().is_terminal() {
        anstream::stderr()
    } else {
        anstream::AutoStream::never(io::stderr())
    }
    .lock();
    header(&mut out, report, minimum, rows.len())?;
    if !options.details && !report.findings.is_empty() {
        if rows.iter().any(|row| row.candidate().is_some()) {
            writeln!(
                out,
                "Verify candidate availability and compatibility before upgrading."
            )?;
        }
        if rows.iter().any(|row| row.candidate().is_none()) {
            writeln!(out, "Review = no confirmed upgrade candidate.")?;
        }
    }
    if options.details {
        if report.scope == "all" {
            for root in &report.scan_roots {
                writeln!(out, "Scan root: {}", safe(root))?;
            }
        }
        for row in &rows {
            writeln!(out, "\n{}", detail(row).join("\n"))?;
        }
    } else if !rows.is_empty() {
        let limit = height
            .saturating_sub(15)
            .clamp(2, 5)
            .min(if width < 64 { 3 } else { 5 });
        let visible: Vec<_> = rows.iter().take(limit).collect();
        table(&mut out, &visible, 0, width)?;
        if rows.len() > limit {
            writeln!(
                out,
                "+{}",
                count(rows.len() - limit, "more package version")
            )?;
        } else if rows.len() == 1 && !report.preview {
            let row = &rows[0];
            let advisory = row.findings[0];
            let id = advisory
                .aliases
                .iter()
                .find(|alias| alias.starts_with("CVE-"))
                .unwrap_or(&advisory.advisory);
            let more = match row.findings.len() {
                1 => String::new(),
                n => format!("  +{} more", n - 1),
            };
            writeln!(
                out,
                "Top advisory: {}{more}",
                shorten(&safe(id), width.saturating_sub(15 + more.len()))
            )?;
            if let Some(origin) = row.origins.first() {
                if row.origins.len() == 1 && safe(origin).width() + 8 <= width {
                    writeln!(out, "Source: {}", safe(origin))?;
                } else {
                    writeln!(out, "Sources: {}", row.origins.len())?;
                }
            }
        }
        if !options.interactive {
            writeln!(
                out,
                "\n\x1b[36m-i\x1b[0m browse & search   \x1b[36m--details\x1b[0m full report"
            )?;
        }
    }
    out.flush()?;
    diagnostics(&mut err, report, &options, width)?;
    Ok(())
}
