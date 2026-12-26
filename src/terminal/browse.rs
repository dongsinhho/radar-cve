//! Interactive report. All navigation and filtering operate on the original scan.
use super::{Report, Row, Severity, count, detail, safe, shorten};
use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute, queue,
    style::{Attribute, Color, Print, ResetColor, SetAttribute, SetForegroundColor},
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use std::{
    collections::BTreeMap,
    io::{self, IsTerminal, Write},
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

pub(super) fn available() -> bool {
    if !io::stdout().is_terminal() || super::plain_terminal() {
        return false;
    }
    // The shell helper may already be reading stdin. Crossterm falls back
    // to the controlling terminal on Unix in that case.
    #[cfg(unix)]
    if !io::stdin().is_terminal() {
        return std::fs::File::open("/dev/tty").is_ok();
    }
    io::stdin().is_terminal()
}

#[cfg(windows)]
mod windows;

struct Screen {
    #[cfg(windows)]
    _input: windows::ConsoleInput,
}

impl Screen {
    fn enter() -> io::Result<Self> {
        #[cfg(not(windows))]
        terminal::enable_raw_mode()?;
        let screen = Self {
            #[cfg(windows)]
            _input: windows::ConsoleInput::enter()?,
        };
        execute!(
            io::stdout(),
            EnterAlternateScreen,
            Hide,
            Clear(ClearType::All)
        )?;
        Ok(screen)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = execute!(
            io::stdout(),
            SetAttribute(Attribute::Reset),
            Show,
            LeaveAlternateScreen
        );
        #[cfg(not(windows))]
        let _ = terminal::disable_raw_mode();
    }
}

struct Source<'a> {
    path: &'a str,
    packages: Vec<usize>,
    open: bool,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Node {
    Source(usize),
    Package(usize, Option<usize>),
    Errors,
    Skipped,
}

struct Tree<'a> {
    report: &'a Report,
    rows: &'a [Row<'a>],
    sources: Vec<Source<'a>>,
    visible: Vec<Node>,
    selected: usize,
    query: String,
    before_search: usize,
    lines: Vec<String>,
    scroll: usize,
}

impl<'a> Tree<'a> {
    fn new(report: &'a Report, rows: &'a [Row<'a>]) -> Self {
        // One package can belong to several projects. Group by complete
        // origin, never by basename, and retain the scan's severity order.
        let mut sources = Vec::new();
        let mut indices = BTreeMap::new();
        for (i, row) in rows.iter().enumerate() {
            for path in row.origins {
                let index = *indices.entry(path).or_insert_with(|| {
                    sources.push(Source {
                        path,
                        packages: vec![],
                        open: false,
                    });
                    sources.len() - 1
                });
                sources[index].packages.push(i);
            }
        }
        let mut tree = Self {
            report,
            rows,
            sources,
            visible: vec![],
            selected: 0,
            query: String::new(),
            before_search: 0,
            lines: vec![],
            scroll: 0,
        };
        tree.rebuild();
        tree
    }

    fn rebuild(&mut self) {
        self.visible.clear();
        if self.query.is_empty() {
            for (i, source) in self.sources.iter().enumerate() {
                self.visible.push(Node::Source(i));
                if source.open {
                    self.visible
                        .extend(source.packages.iter().map(|&p| Node::Package(p, Some(i))));
                }
            }
            if !self.report.errors.is_empty() {
                self.visible.push(Node::Errors);
            }
            if !self.report.skipped.is_empty() {
                self.visible.push(Node::Skipped);
            }
        } else {
            // Direct search returns each version once, even when its source
            // is collapsed or the version is shared by several lockfiles.
            let query = self.query.to_lowercase();
            let contains = |s: &String| s.to_lowercase().contains(&query);
            let mut secondary = Vec::new();
            for (i, row) in self.rows.iter().enumerate() {
                if contains(&row.key.name)
                    || row.findings.iter().any(|f| {
                        contains(&f.severity)
                            || contains(&f.advisory)
                            || f.aliases.iter().any(contains)
                    })
                {
                    self.visible.push(Node::Package(i, None));
                } else if contains(&row.key.ecosystem)
                    || contains(&row.key.version)
                    || row.origins.iter().any(contains)
                {
                    secondary.push(Node::Package(i, None));
                }
            }
            self.visible.extend(secondary);
        }
        self.selected = self.selected.min(self.visible.len().saturating_sub(1));
    }

    fn search(&mut self, c: Option<char>) {
        if self.query.is_empty() {
            self.before_search = self.selected;
        }
        match c {
            Some(c) => self.query.push(c),
            None => {
                self.query.pop();
            }
        }
        self.selected = if self.query.is_empty() {
            self.before_search
        } else {
            0
        };
        self.rebuild();
    }

    fn back(&mut self) -> bool {
        if !self.lines.is_empty() {
            self.lines.clear();
            self.scroll = 0;
        } else if !self.query.is_empty() {
            self.query.clear();
            self.selected = self.before_search;
            self.rebuild();
        } else {
            match self.visible.get(self.selected) {
                Some(Node::Package(_, Some(i))) => {
                    self.selected = self
                        .visible
                        .iter()
                        .position(|n| n == &Node::Source(*i))
                        .unwrap();
                }
                Some(Node::Source(i)) if self.sources[*i].open => {
                    self.sources[*i].open = false;
                    self.rebuild();
                }
                _ => return true,
            }
        }
        false
    }

    fn open(&mut self, right: bool) {
        match self.visible.get(self.selected).copied() {
            Some(Node::Source(i)) if right && self.sources[i].open => self.selected += 1,
            Some(Node::Source(i)) => {
                self.sources[i].open = !self.sources[i].open;
                self.rebuild();
            }
            Some(Node::Package(i, _)) => self.lines = detail(&self.rows[i]),
            Some(Node::Errors) => self.lines = self.report.errors.iter().map(|s| safe(s)).collect(),
            Some(Node::Skipped) => {
                self.lines = self.report.skipped.iter().map(|s| safe(s)).collect()
            }
            None => (),
        }
    }

    // Returns true when the user exits the browser.
    fn key(&mut self, key: KeyEvent, page: usize, length: usize) -> bool {
        use KeyCode::*;
        if key.kind == KeyEventKind::Release {
            return false;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return matches!(key.code, Char('c' | 'd' | 'q'));
        }
        let in_detail = !self.lines.is_empty();
        let pos = if in_detail {
            &mut self.scroll
        } else {
            &mut self.selected
        };
        let last = length.saturating_sub(if in_detail { page } else { 1 });
        match key.code {
            Esc => return self.back(),
            Left => {
                self.back();
            }
            Up => *pos = pos.saturating_sub(1),
            Down => *pos = (*pos + 1).min(last),
            Home => *pos = 0,
            End => *pos = last,
            PageUp => *pos = pos.saturating_sub(page),
            PageDown => *pos = (*pos + page).min(last),
            Enter | Right if !in_detail => self.open(key.code == Right),
            Enter | Backspace if in_detail => {
                self.back();
            }
            Backspace if !self.query.is_empty() => self.search(None),
            Char(c) if !in_detail && !c.is_control() && self.query.len() < 512 => {
                self.search(Some(c))
            }
            _ => (),
        }
        false
    }

    fn label(&self, node: Node, width: usize) -> (String, Option<Color>) {
        let severity = |row: &Row<'_>| {
            row.findings.first().map(|f| match f.severity.as_str() {
                "CRITICAL" | "HIGH" => Color::Red,
                "MEDIUM" => Color::Yellow,
                "LOW" => Color::Cyan,
                _ => Color::Magenta,
            })
        };
        match node {
            Node::Source(i) => {
                let src = &self.sources[i];
                let first = &self.rows[src.packages[0]];
                let level = first
                    .findings
                    .first()
                    .map_or(String::new(), |f| format!("{}  ", safe(&f.severity)));
                let marker = if src.open { "[-]" } else { "[+]" };
                let info = if width < 54 {
                    format!("{marker} {level}")
                } else {
                    format!(
                        "{marker}  {level}{}  ",
                        count(src.packages.len(), "package")
                    )
                };
                let path = safe(src.path);
                let space = width.saturating_sub(info.width());
                // Keep both workspace and filename visible on long paths.
                let label = if path.width() > space && space > 32 {
                    let tail = path.rsplit(['/', '\\']).next().unwrap_or(&path);
                    let tail = shorten(tail, (space / 3).max(12));
                    format!("{}/{}", shorten(&path, space - tail.width() - 1), tail)
                } else {
                    path
                };
                (format!("{info}{label}"), severity(first))
            }
            Node::Package(i, parent) => {
                let row = &self.rows[i];
                let prefix = if parent.is_some() { "  |-- " } else { "" };
                let mut text = format!(
                    "{prefix}{}:{}@{}",
                    row.key.ecosystem, row.key.name, row.key.version
                );
                if let Some(f) = row.findings.first() {
                    text.push_str(&format!(
                        "  {}  {}  {}",
                        f.severity,
                        count(row.findings.len(), "issue"),
                        row.candidate()
                            .map_or("Review".into(), |v| format!("-> {v}"))
                    ));
                }
                if parent.is_none() {
                    text.push_str(&format!("  {}", count(row.origins.len(), "source")));
                }
                (safe(&text), severity(row))
            }
            Node::Errors => (
                format!("[+] Errors ({})", self.report.errors.len()),
                Some(Color::Red),
            ),
            Node::Skipped => (
                format!("[+] Skipped ({})", self.report.skipped.len()),
                Some(Color::Yellow),
            ),
        }
    }
}

fn wrap(lines: &[String], width: usize) -> Vec<String> {
    let mut result = Vec::new();
    for line in lines {
        let mut current = String::new();
        let mut used = 0;
        for c in line.chars() {
            let size = c.width().unwrap_or(0);
            if used + size > width {
                result.push(std::mem::take(&mut current));
                used = 0;
            }
            current.push(c);
            used += size;
        }
        result.push(current);
    }
    result
}

struct Frame {
    width: usize,
    height: usize,
    color: bool,
    buffer: Vec<u8>,
}

impl Frame {
    fn line(
        &mut self,
        y: usize,
        value: &str,
        selected: bool,
        color: Option<Color>,
    ) -> io::Result<()> {
        let text = shorten(value, self.width);
        queue!(
            self.buffer,
            MoveTo(0, y as u16),
            Clear(ClearType::CurrentLine)
        )?;
        if self.color
            && let Some(c) = color
        {
            queue!(self.buffer, SetForegroundColor(c))?;
        }
        if selected {
            queue!(self.buffer, SetAttribute(Attribute::Reverse))?;
        }
        queue!(
            self.buffer,
            Print(text),
            SetAttribute(Attribute::Reset),
            ResetColor
        )
    }

    fn draw(&mut self, tree: &Tree<'_>, minimum: Severity, lines: &[String]) -> io::Result<()> {
        self.buffer.clear();
        let report = tree.report;
        let status = if report.preview { "PREVIEW" } else { "SCAN" };
        let warning = if report.status == "incomplete" {
            " INCOMPLETE"
        } else {
            ""
        };
        let filter = if report.preview || matches!(minimum, Severity::All) {
            String::new()
        } else {
            format!("  {minimum:?}+ and unknown")
        };
        let scope = if report.root_only {
            "direct only"
        } else {
            &report.scope
        };
        self.line(
            0,
            &format!("radar-cve  {status}{warning}  /  {scope}{filter}"),
            false,
            Some(if warning.is_empty() {
                Color::Cyan
            } else {
                Color::Yellow
            }),
        )?;
        let summary = if report.preview {
            format!(
                "{}  |  No vulnerability lookup",
                count(tree.rows.len(), "package")
            )
        } else {
            format!(
                "{}  |  {} affected / {} eligible",
                count(report.findings.len(), "finding"),
                tree.rows.len(),
                report.inventory.len()
            )
        };
        self.line(
            1,
            &format!(
                "{summary}  |  {} skipped  |  {} errors",
                report.skipped.len(),
                report.errors.len()
            ),
            false,
            None,
        )?;
        let in_detail = !lines.is_empty();
        let search = if in_detail {
            match tree.visible[tree.selected] {
                Node::Skipped => "Skipped entries",
                Node::Errors => "Errors",
                _ => "Package details",
            }
            .to_string()
        } else if tree.query.is_empty() {
            "Search: type a package, path or CVE".into()
        } else {
            format!(
                "Search: {}  |  {}",
                safe(&tree.query),
                count(tree.visible.len(), "result")
            )
        };
        self.line(2, &search, false, Some(Color::Cyan))?;
        let page = self.height - 6;
        let offset = if in_detail {
            tree.scroll
        } else {
            tree.selected / page * page
        };
        for i in 0..page {
            let at = offset + i;
            if in_detail {
                self.line(3 + i, lines.get(at).map_or("", String::as_str), false, None)?;
            } else if let Some(node) = tree.visible.get(at) {
                let (text, color) = tree.label(*node, self.width - 2);
                let focus = at == tree.selected;
                let prefix = if focus { "> " } else { "  " };
                self.line(3 + i, &format!("{prefix}{text}"), focus, color)?;
            } else if i == 0 {
                self.line(
                    3,
                    "No matches. Esc clears the search.",
                    false,
                    Some(Color::Yellow),
                )?;
            } else {
                self.line(3 + i, "", false, None)?;
            }
        }
        let bottom = self.height - 3;
        let position = if in_detail {
            format!(
                "Lines {}-{} / {}",
                offset + 1,
                (offset + page).min(lines.len()),
                lines.len()
            )
        } else if let Some(node) = tree.visible.get(tree.selected) {
            let context = match *node {
                Node::Source(i) => {
                    let source = &tree.sources[i];
                    let row = &tree.rows[source.packages[0]];
                    if source.packages.len() == 1 {
                        format!(
                            "{}@{}  |  {}",
                            safe(&row.key.name),
                            safe(&row.key.version),
                            safe(source.path)
                        )
                    } else {
                        format!(
                            "{}  |  {}",
                            count(source.packages.len(), "package"),
                            safe(source.path)
                        )
                    }
                }
                Node::Package(i, _) => safe(&tree.rows[i].key.name),
                _ => "Enter to inspect".into(),
            };
            format!("{}/{}   {context}", tree.selected + 1, tree.visible.len())
        } else {
            String::new()
        };
        self.line(bottom, &position, false, None)?;
        let actions = if self.width < 48 {
            if in_detail {
                "Up/Down   Esc back"
            } else {
                "Up/Down   Enter open"
            }
        } else if in_detail {
            "Up/Down scroll   PgUp/PgDn page   Enter back"
        } else {
            "Up/Down move   Enter expand or open   Left back"
        };
        self.line(bottom + 1, actions, false, Some(Color::Cyan))?;
        let escape = if self.width < 34 || in_detail {
            "Esc back"
        } else if !tree.query.is_empty() {
            "Esc clear search"
        } else {
            "Esc back or exit"
        };
        self.line(bottom + 2, &format!("{escape}   Ctrl+C quit"), false, None)?;
        let mut stdout = io::stdout().lock();
        stdout.write_all(&self.buffer)?;
        stdout.flush()
    }
}

pub(super) fn run(report: &Report, rows: &[Row<'_>], minimum: Severity) -> io::Result<()> {
    let mut tree = Tree::new(report, rows);
    let _screen = Screen::enter()?;
    let mut frame = Frame {
        width: 0,
        height: 0,
        color: std::env::var_os("NO_COLOR").is_none(),
        buffer: Vec::new(),
    };
    let mut lines = Vec::new();
    loop {
        let (width, height) = terminal::size()?;
        if width < 24 || height < 8 {
            execute!(
                io::stdout(),
                MoveTo(0, 0),
                Clear(ClearType::All),
                Print("Resize or Esc")
            )?;
            if let Event::Key(k) = event::read()?
                && matches!(k.code, KeyCode::Esc | KeyCode::Char('c'))
            {
                return Ok(());
            }
            continue;
        }
        if tree.lines.is_empty() {
            lines.clear();
        } else if lines.is_empty() || frame.width != width as usize - 1 {
            lines = wrap(&tree.lines, width as usize - 1);
        }
        frame.width = width as usize - 1;
        frame.height = height as usize;
        let page = frame.height - 6;
        tree.scroll = tree.scroll.min(lines.len().saturating_sub(page));
        frame.draw(&tree, minimum, &lines)?;
        let length = if lines.is_empty() {
            tree.visible.len()
        } else {
            lines.len()
        };
        loop {
            match event::read()? {
                Event::Resize(_, _) => break,
                Event::Key(key) if key.kind != KeyEventKind::Release => {
                    if tree.key(key, page, length) {
                        return Ok(());
                    }
                    break;
                }
                _ => (),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::terminal::{rows, tests::fixture};
    use KeyCode::*;

    fn press(tree: &mut Tree<'_>, code: KeyCode) -> bool {
        let length = if tree.lines.is_empty() {
            tree.visible.len()
        } else {
            tree.lines.len()
        };
        tree.key(KeyEvent::new(code, KeyModifiers::NONE), 3, length)
    }

    #[test]
    fn source_expansion_and_search_keep_the_selected_project() {
        let mut report = fixture();
        // Same package in two lockfiles with the same basename.
        report.findings[0]
            .origins
            .push("second/npm/lockfile".into());
        let rows = rows(&report);
        let mut tree = Tree::new(&report, &rows);
        assert_eq!(
            tree.visible,
            vec![Node::Source(0), Node::Source(1), Node::Source(2)]
        );
        assert!(tree.label(Node::Source(0), 78).0.contains("CRITICAL"));
        press(&mut tree, Enter);
        press(&mut tree, Down);
        assert_eq!(tree.visible[tree.selected], Node::Package(0, Some(0)));
        for c in "cVe-2000-0002".chars() {
            press(&mut tree, Char(c));
        }
        assert_eq!(tree.visible, vec![Node::Package(0, None)]);
        press(&mut tree, Enter);
        let text = tree.lines.join("\n");
        assert!(
            text.contains("DEMO-2")
                && text.contains("second/npm/lockfile")
                && text.contains("app/npm/lockfile")
        );
        press(&mut tree, PageDown);
        assert_eq!(tree.scroll, 3);
        assert!(!press(&mut tree, Esc));
        assert_eq!(tree.scroll, 0);
        assert!(!tree.query.is_empty());
        assert!(!press(&mut tree, Esc));
        assert_eq!(tree.visible[tree.selected], Node::Package(0, Some(0)));
        press(&mut tree, Left);
        press(&mut tree, Left);
        assert!(!tree.sources[0].open);
        assert!(press(&mut tree, Esc));
    }

    #[test]
    fn typing_filters_without_a_command_and_no_results_is_recoverable() {
        let report = fixture();
        let rows = rows(&report);
        let mut tree = Tree::new(&report, &rows);
        for c in "demoz".chars() {
            press(&mut tree, Char(c));
        }
        assert!(tree.visible.is_empty());
        press(&mut tree, Enter);
        press(&mut tree, Backspace);
        assert_eq!(tree.visible.len(), 3);
        press(&mut tree, Esc);
        for c in "app/pypi".chars() {
            press(&mut tree, Char(c));
        }
        assert_eq!(tree.visible, vec![Node::Package(2, None)]);
        assert!(tree.key(KeyEvent::new(Char('c'), KeyModifiers::CONTROL), 5, 1));
    }

    #[test]
    fn errors_and_skips_remain_accessible_without_any_packages() {
        let mut report = fixture();
        report.findings.clear();
        report.skipped.push("untrusted\x1b[2J\ntext".into());
        report.errors.push("fixture-error".into());
        let mut tree = Tree::new(&report, &[]);
        press(&mut tree, Right);
        assert_eq!(tree.lines, ["fixture-error"]);
        press(&mut tree, Left);
        press(&mut tree, Down);
        press(&mut tree, Enter);
        assert!(!tree.lines[0].contains(['\x1b', '\n']));
        let lines = wrap(&tree.lines, 9);
        assert!(lines.len() > 1 && lines.iter().all(|s| s.width() <= 9));
        assert_eq!(lines.concat(), tree.lines[0]);
    }
}
