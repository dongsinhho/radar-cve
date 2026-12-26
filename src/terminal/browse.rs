use super::{Report, Row, detail, safe, table};
use std::io::{self, BufRead, IsTerminal, Write};
use unicode_width::UnicodeWidthChar;

pub(super) fn input() -> Option<Box<dyn BufRead>> {
    if !io::stdout().is_terminal() {
        return None;
    }
    if io::stdin().is_terminal() {
        return Some(Box::new(io::stdin().lock()));
    }
    // The Linux one-shot helper reads its shell script from stdin.
    #[cfg(unix)]
    if let Ok(tty) = std::fs::File::open("/dev/tty") {
        return Some(Box::new(io::BufReader::new(tty)));
    }
    None
}

fn matches(row: &Row<'_>, query: &str) -> bool {
    let contains = |s: &String| s.to_lowercase().contains(query);
    query.is_empty()
        || contains(&row.key.name)
        || contains(&row.key.ecosystem)
        || contains(&row.key.version)
        || row.origins.iter().any(contains)
        || row.findings.iter().any(|f| {
            contains(&f.advisory) || contains(&f.severity) || f.aliases.iter().any(contains)
        })
}

fn prompt(input: &mut impl BufRead, out: &mut impl Write, message: &str) -> io::Result<String> {
    write!(out, "\x1b[36m{message}\x1b[0m > ")?;
    out.flush()?;
    let mut command = String::new();
    if input.read_line(&mut command)? == 0 {
        return Ok("q".into());
    }
    Ok(command.trim().to_owned())
}

// Page by physical lines so a long path or an advisory with many aliases
// cannot push the start of a detail view off screen.
fn pages(
    input: &mut impl BufRead,
    out: &mut impl Write,
    lines: impl Iterator<Item = String>,
    width: usize,
    height: usize,
) -> io::Result<bool> {
    let mut page = Vec::new();
    for line in lines {
        let mut current = String::new();
        let mut used = 0;
        for c in line.chars() {
            let size = c.width().unwrap_or(0);
            if used + size > width - 1 {
                page.push(std::mem::take(&mut current));
                used = 0;
            }
            current.push(c);
            used += size;
        }
        page.push(current);
    }
    if page.is_empty() {
        writeln!(out, "No entries.")?;
        return Ok(false);
    }
    let mut start = 0;
    let size = height - 4;
    loop {
        let end = (start + size).min(page.len());
        writeln!(out, "\n{}", page[start..end].join("\n"))?;
        let hint = if end < page.len() {
            "Enter next / p prev / b back / q quit"
        } else {
            "Enter back / p prev / q quit"
        };
        match prompt(input, out, hint)?.as_str() {
            "q" => return Ok(true),
            "p" => start = start.saturating_sub(size),
            "b" => return Ok(false),
            "" | "n" if end < page.len() => start = end,
            "" => return Ok(false),
            _ => continue,
        }
    }
}

pub(super) fn run(
    input: &mut impl BufRead,
    out: &mut impl Write,
    report: &Report,
    rows: &[Row<'_>],
    width: usize,
    height: usize,
) -> io::Result<()> {
    let size = (height.saturating_sub(13) / if width < 64 { 2 } else { 1 }).clamp(2, 8);
    let mut filtered: Vec<_> = rows.iter().collect();
    let mut start = 0;
    loop {
        let end = (start + size).min(filtered.len());
        table(out, &filtered[start..end], start, width)?;
        if filtered.is_empty() {
            writeln!(out, "No matching rows.")?;
        } else if filtered.len() > size {
            writeln!(
                out,
                "{}-{} of {}   [n] next  [p] prev",
                start + 1,
                end,
                filtered.len()
            )?;
        }
        let command = prompt(
            input,
            out,
            "Row #  /text search  / reset  [s] skipped  [e] errors  [q] quit",
        )?;
        match command.as_str() {
            "q" => return Ok(()),
            "n" | "" if end < filtered.len() => start = end,
            "p" => start = start.saturating_sub(size),
            "s" | "e" => {
                let entries = if command == "s" {
                    &report.skipped
                } else {
                    &report.errors
                };
                if pages(input, out, entries.iter().map(|s| safe(s)), width, height)? {
                    return Ok(());
                }
            }
            text if text.starts_with('/') => {
                let query = text[1..].trim().to_lowercase();
                filtered = rows.iter().filter(|row| matches(row, &query)).collect();
                start = 0;
            }
            _ => {
                let Some(row) = command
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .and_then(|i| filtered.get(i))
                else {
                    writeln!(out, "Enter a row number, /text or q.")?;
                    continue;
                };
                if pages(input, out, detail(row).into_iter(), width, height)? {
                    return Ok(());
                }
            }
        }
    }
}
