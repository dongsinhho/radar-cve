use super::{Inventory, is_input, process};
use globset::GlobSet;
use std::{
    collections::{BTreeSet, VecDeque},
    fs,
    path::{Path, PathBuf},
};

const MAX_WORK: usize = 100_000;
const MAX_ENTRIES: usize = 5_000_000;
const MAX_QUEUE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
pub struct Traversal {
    pub max_entries: Option<usize>,
    pub max_depth: usize,
    pub full_disk: bool,
    pub root_only: bool,
    pub include_caches: bool,
}

impl Default for Traversal {
    fn default() -> Self {
        Self {
            max_entries: None,
            max_depth: 32,
            full_disk: false,
            root_only: false,
            include_caches: false,
        }
    }
}

// An explicit --max-entries keeps the original per-entry accounting. In
// automatic mode, ordinary files cost a directory listing but no further I/O.
#[derive(Default)]
struct Budget {
    entries: usize,
    work: usize,
}

impl Budget {
    fn visit(&mut self, limit: Option<usize>, work: bool) -> Result<(), String> {
        self.entries += 1;
        self.work += usize::from(work);
        let cap = limit.unwrap_or(MAX_ENTRIES);
        if self.entries > cap {
            return Err(format!(
                "traversal entry limit reached (budget: {cap} entries per root)"
            ));
        }
        if limit.is_none() && self.work > MAX_WORK {
            return Err(format!(
                "traversal work limit reached (budget: {MAX_WORK} directories and metadata files per root)"
            ));
        }
        Ok(())
    }
}

fn package_cache(parent: &Path, name: &str) -> bool {
    match name {
        "registry" => parent.ends_with(".cargo"),
        "db" => parent.ends_with(".cargo/git"),
        "mod" => parent.ends_with("go/pkg"),
        "_cacache" => parent.ends_with(".npm") || parent.ends_with("npm-cache"),
        "go-build" | "pip" | "uv" | "pypoetry" | "yarn" => parent.ends_with(".cache"),
        "store" => parent.ends_with(".local/share/pnpm") || parent.ends_with("AppData/Local/pnpm"),
        "Cache" => parent.ends_with("AppData/Local/pip"),
        "cache" => parent.ends_with("AppData/Local/uv"),
        _ => false,
    }
}

fn pruned(name: &str, volume_child: bool) -> bool {
    matches!(name, "node_modules" | ".git" | "target")
        || (volume_child
            && matches!(
                name,
                "proc" | "sys" | "dev" | "run" | "$Recycle.Bin" | "System Volume Information"
            ))
}

#[cfg(windows)]
fn is_link(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_link(meta: &fs::Metadata) -> bool {
    meta.is_symlink()
}

pub fn projects_bounded(
    roots: &[PathBuf],
    out: &mut Inventory,
    exclude: &GlobSet,
    only: &[&str],
    options: Traversal,
) {
    let mut seen_roots = BTreeSet::new();
    let mut seen_files = BTreeSet::new();
    for root in roots {
        if exclude.is_match(root) || root.file_name().is_some_and(|n| exclude.is_match(n)) {
            continue;
        }
        match fs::symlink_metadata(root) {
            Ok(meta) if is_link(&meta) => {
                out.errors.push(format!(
                    "Refusing to follow linked root: {}",
                    root.display()
                ));
                continue;
            }
            Ok(_) => {}
            Err(e) => {
                out.errors.push(format!("{}: {e}", root.display()));
                continue;
            }
        }
        let canonical = match root.canonicalize() {
            Ok(path) => path,
            Err(e) => {
                out.errors.push(format!("{}: {e}", root.display()));
                continue;
            }
        };
        if !seen_roots.insert(canonical) {
            continue;
        }
        if let Err(reason) = options.walk(root, out, exclude, only, &mut seen_files) {
            out.errors.push(format!("{}: {reason}", root.display()));
        }
    }
}

impl Traversal {
    fn walk(
        self,
        root: &Path,
        out: &mut Inventory,
        exclude: &GlobSet,
        only: &[&str],
        seen_files: &mut BTreeSet<PathBuf>,
    ) -> Result<(), String> {
        let mut budget = Budget::default();
        budget.visit(self.max_entries, true)?;
        let mut depth_reported = false;
        let mut queue = VecDeque::from([(root.to_path_buf(), 0usize)]);
        let mut queued_bytes = root.as_os_str().len();
        #[cfg(unix)]
        let mut device = None;

        // Keep paths, never open directory handles, between levels. Recheck
        // each queued directory before opening it, including Windows junctions.
        while let Some((dir, depth)) = queue.pop_front() {
            queued_bytes -= dir.as_os_str().len();
            let meta = match fs::symlink_metadata(&dir) {
                Ok(meta) => meta,
                Err(e) => {
                    out.errors.push(format!("{}: {e}", dir.display()));
                    continue;
                }
            };
            if is_link(&meta) {
                if depth == 0 {
                    return Err("Refusing to follow linked root".into());
                }
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if *device.get_or_insert(meta.dev()) != meta.dev() {
                    continue;
                }
            }
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) => {
                    out.errors.push(format!("{}: {e}", dir.display()));
                    continue;
                }
            };
            out.directories_read
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            for entry in entries {
                let (entry, kind) = match entry.and_then(|e| e.file_type().map(|t| (e, t))) {
                    Ok(pair) => pair,
                    Err(e) => {
                        budget.visit(self.max_entries, true)?;
                        out.errors.push(format!("{}: {e}", dir.display()));
                        continue;
                    }
                };
                let name = entry.file_name();
                let file = name.to_str().unwrap_or("");
                if !exclude.is_empty()
                    && (exclude.is_match(&name) || exclude.is_match(entry.path()))
                {
                    continue;
                }
                if kind.is_dir() {
                    if self.root_only || pruned(file, self.full_disk && depth == 0) {
                        continue;
                    }
                    if !self.include_caches && package_cache(&dir, file) {
                        out.cache_dirs_pruned += 1;
                        continue;
                    }
                }
                let input = kind.is_file() && is_input(&dir, file, only);
                budget.visit(self.max_entries, kind.is_dir() || input)?;
                if depth >= self.max_depth {
                    if !depth_reported {
                        out.errors.push(format!(
                            "{}: traversal depth limit reached (budget: {} levels below root)",
                            root.display(),
                            self.max_depth
                        ));
                        depth_reported = true;
                    }
                    break;
                }
                if kind.is_dir() {
                    let path = entry.path();
                    queued_bytes += path.as_os_str().len();
                    if queued_bytes > MAX_QUEUE_BYTES {
                        return Err(
                            "traversal queue limit reached (64 MiB of directory paths)".into()
                        );
                    }
                    queue.push_back((path, depth + 1));
                } else if input {
                    #[cfg(windows)]
                    match entry.metadata() {
                        Ok(meta) if is_link(&meta) => continue,
                        Err(e) => {
                            out.errors.push(format!("{}: {e}", entry.path().display()));
                            continue;
                        }
                        _ => {}
                    }
                    process(&entry.path(), file, out, seen_files);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_limits_separate_directory_work_from_listing_cost() {
        let mut budget = Budget::default();
        for _ in 0..=MAX_WORK {
            budget.visit(None, false).unwrap();
        }
        assert_eq!(budget.work, 0);
        budget.work = MAX_WORK - 1;
        budget.visit(None, true).unwrap();
        assert!(budget.visit(None, true).unwrap_err().contains("work limit"));
        budget.visit(Some(MAX_ENTRIES), true).unwrap();
        let mut listing = Budget {
            entries: MAX_ENTRIES - 1,
            work: 0,
        };
        listing.visit(None, false).unwrap();
        assert!(
            listing
                .visit(None, false)
                .unwrap_err()
                .contains("entry limit")
        );
    }
}
