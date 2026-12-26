use crate::model::Inventory;
use regex::Regex;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use walkdir::WalkDir;

const LIMIT: u64 = 32 * 1024 * 1024;
pub(crate) fn read(path: &Path) -> Result<String, String> {
    let metadata = fs::metadata(path).map_err(|e| e.to_string())?;
    if metadata.len() > LIMIT {
        return Err("file exceeds 32 MiB".into());
    }
    fs::read_to_string(path)
        .map(|s| s.trim_start_matches('\u{feff}').to_string())
        .map_err(|e| e.to_string())
}
fn path_name(path: &Path) -> String {
    path.display().to_string()
}
pub(crate) fn python_name(name: &str) -> String {
    Regex::new(r"[-_.]+")
        .unwrap()
        .replace_all(&name.to_ascii_lowercase(), "-")
        .into_owned()
}
fn npm(path: &Path, out: &mut Inventory) -> Result<(), String> {
    let value: Value = serde_json::from_str(&read(path)?).map_err(|e| format!("{e}"))?;
    let version = value
        .get("lockfileVersion")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if version != 2 && version != 3 {
        return Err(format!("unsupported npm lockfile version {version}"));
    }
    let packages = value
        .get("packages")
        .and_then(Value::as_object)
        .ok_or("missing packages")?;
    for (key, pkg) in packages {
        let Some((_, name)) = key.rsplit_once("node_modules/") else {
            continue;
        };
        if pkg.get("link").and_then(Value::as_bool) == Some(true) {
            out.skipped
                .push(format!("{}: linked npm package {name}", path.display()));
            continue;
        }
        let original = name;
        let name = pkg.get("name").and_then(Value::as_str).unwrap_or(original);
        let resolved = pkg.get("resolved").and_then(Value::as_str).unwrap_or("");
        if !resolved.starts_with("https://registry.npmjs.org/") {
            out.skipped.push(format!(
                "{}: npm {name} has non-public or unknown source",
                path.display()
            ));
            continue;
        }
        if let Some(version) = pkg.get("version").and_then(Value::as_str) {
            out.add_alias("npm", name, version, original, &path_name(path));
        } else {
            out.skipped
                .push(format!("{}: npm {name} missing version", path.display()));
        }
    }
    Ok(())
}
fn requirements(path: &Path, out: &mut Inventory) -> Result<(), String> {
    let pattern = Regex::new(
        r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)$",
    )
    .unwrap();
    for line in read(path)?.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(c) = pattern.captures(line) {
            out.add_unknown("PyPI", &python_name(&c[1]), &c[2], &path_name(path));
        } else {
            out.skipped
                .push(format!("{}: unsupported requirement", path.display()));
        }
    }
    Ok(())
}
fn cargo(path: &Path, out: &mut Inventory) -> Result<(), String> {
    let value: toml::Value = read(path)?
        .parse::<toml::Value>()
        .map_err(|e| e.to_string())?;
    let packages = value
        .get("package")
        .and_then(|v| v.as_array())
        .ok_or("missing package list")?;
    for pkg in packages {
        let (Some(name), Some(version)) = (
            pkg.get("name").and_then(|v| v.as_str()),
            pkg.get("version").and_then(|v| v.as_str()),
        ) else {
            return Err("package missing name or version".into());
        };
        if pkg.get("source").and_then(|v| v.as_str())
            == Some("registry+https://github.com/rust-lang/crates.io-index")
        {
            out.add("crates.io", name, version, &path_name(path));
        } else {
            out.skipped.push(format!(
                "{}: Cargo {name} has non-registry source",
                path.display()
            ));
        }
    }
    Ok(())
}
fn go(path: &Path, out: &mut Inventory) -> Result<(), String> {
    let text = read(path)?;
    let mut block = "";
    let mut requires = Vec::new();
    let mut replaces: BTreeMap<(String, Option<String>), Vec<String>> = BTreeMap::new();
    for line in text.lines() {
        let line = line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == ")" {
            block = "";
            continue;
        }
        if line == "require (" {
            block = "require";
            continue;
        }
        if line == "replace (" {
            block = "replace";
            continue;
        }
        let (kind, content) = if !block.is_empty() {
            (block, line)
        } else if let Some(rest) = line.strip_prefix("require ") {
            ("require", rest)
        } else if let Some(rest) = line.strip_prefix("replace ") {
            ("replace", rest)
        } else {
            continue;
        };
        let fields: Vec<_> = content.split_whitespace().collect();
        if kind == "require" && fields.len() == 2 && fields[1].starts_with('v') {
            requires.push((
                fields[0].trim_matches('"').to_string(),
                fields[1].to_string(),
            ));
        } else if kind == "replace" {
            let Some(arrow) = fields.iter().position(|s| *s == "=>") else {
                return Err("invalid Go replace directive".into());
            };
            if !(1..=2).contains(&arrow) || !(1..=2).contains(&(fields.len() - arrow - 1)) {
                return Err("invalid Go replacement".into());
            }
            replaces.insert(
                (
                    fields[0].trim_matches('"').to_string(),
                    fields
                        .get(1)
                        .filter(|_| arrow == 2)
                        .map(|s| (*s).to_string()),
                ),
                fields[arrow + 1..]
                    .iter()
                    .map(|s| s.trim_matches('"').to_string())
                    .collect(),
            );
        } else {
            out.skipped
                .push(format!("{}: unsupported Go requirement", path.display()));
        }
    }
    if !block.is_empty() {
        return Err("unterminated Go directive".into());
    }
    for (name, version) in requires {
        let replacement = replaces
            .get(&(name.clone(), Some(version.clone())))
            .or_else(|| replaces.get(&(name.clone(), None)));
        match replacement {
            Some(fields) if fields.len() == 2 && fields[1].starts_with('v') => out
                .add_unknown_alias(
                    "Go",
                    &fields[0],
                    fields[1].trim_start_matches('v'),
                    &name,
                    &path_name(path),
                ),
            Some(_) => out.skipped.push(format!(
                "{}: Go local replacement for {name}",
                path.display()
            )),
            None => out.add_unknown(
                "Go",
                &name,
                version.trim_start_matches('v'),
                &path_name(path),
            ),
        }
    }
    Ok(())
}
fn installed_metadata(path: &Path, out: &mut Inventory) -> Result<(), String> {
    let mut name = None;
    let mut version = None;
    for line in read(path)?.lines() {
        if let Some(v) = line.strip_prefix("Name: ") {
            name = Some(v.to_string());
        }
        if let Some(v) = line.strip_prefix("Version: ") {
            version = Some(v.to_string());
        }
        if line.is_empty() {
            break;
        }
    }
    match (name, version) {
        (Some(n), Some(v)) => out.add_unknown("PyPI", &python_name(&n), &v, &path_name(path)),
        _ => return Err("missing metadata name or version".into()),
    };
    Ok(())
}
fn process(
    path: &Path,
    out: &mut Inventory,
    only: &[&str],
    seen_files: &mut std::collections::BTreeSet<PathBuf>,
) {
    let file = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let ecosystem = match file {
        "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock" | "bun.lock" | "bun.lockb" => "npm",
        "requirements.txt" | "METADATA" | "uv.lock" | "poetry.lock" => "PyPI",
        "Cargo.lock" => "crates.io",
        "go.mod" => "Go",
        ".mcp.json" | "mcp.json" | "claude_desktop_config.json" => "MCP",
        "config.toml"
            if path
                .parent()
                .and_then(|p| p.file_name())
                .is_some_and(|n| n == ".codex") =>
        {
            "MCP"
        }
        _ => return,
    };
    if !only.is_empty() && !only.contains(&ecosystem) {
        return;
    }
    let key = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if !seen_files.insert(key) {
        return;
    }
    let result = match file {
        "package-lock.json" => npm(path, out),
        "pnpm-lock.yaml" => crate::lockfiles::pnpm(path, out),
        "yarn.lock" => crate::lockfiles::yarn(path, out),
        "bun.lock" => crate::lockfiles::bun(path, out),
        "bun.lockb" => Err("binary Bun lockfile is unsupported".into()),
        "uv.lock" => crate::lockfiles::uv(path, out),
        "poetry.lock" => crate::lockfiles::poetry(path, out),
        "requirements.txt" => requirements(path, out),
        "Cargo.lock" => cargo(path, out),
        "go.mod" => go(path, out),
        ".mcp.json" | "mcp.json" | "claude_desktop_config.json" => {
            crate::mcp::read_config(path, out)
        }
        "config.toml" if ecosystem == "MCP" => crate::mcp::read_config(path, out),
        "METADATA"
            if path
                .parent()
                .and_then(|p| p.file_name())
                .is_some_and(|n| n.to_string_lossy().ends_with(".dist-info")) =>
        {
            installed_metadata(path, out)
        }
        _ => return,
    };
    if let Err(e) = result {
        out.errors.push(format!("{}: {e}", path.display()));
    }
}
pub fn projects(roots: &[PathBuf], out: &mut Inventory, exclude: &globset::GlobSet, only: &[&str]) {
    projects_bounded(roots, out, exclude, only, 100_000, 32, false);
}

pub fn projects_bounded(
    roots: &[PathBuf],
    out: &mut Inventory,
    exclude: &globset::GlobSet,
    only: &[&str],
    max_entries: usize,
    max_depth: usize,
    full_disk: bool,
) {
    let mut seen_roots = std::collections::BTreeSet::new();
    let mut seen_files = std::collections::BTreeSet::new();
    for root in roots {
        if exclude.is_match(root) || root.file_name().is_some_and(|n| exclude.is_match(n)) {
            continue;
        }
        if !root.is_dir() {
            out.errors
                .push(format!("Not a directory: {}", root.display()));
            continue;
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
        let mut visited = 0usize;
        let mut depth_reported = false;
        for entry in WalkDir::new(root)
            .follow_links(false)
            .same_file_system(true)
            .max_depth(max_depth.saturating_add(1))
            .into_iter()
            .filter_entry(|e| {
                e.depth() == 0
                    || (!exclude.is_match(e.path())
                        && !exclude.is_match(e.file_name())
                        && !(full_disk
                            && e.depth() == 1
                            && matches!(
                                e.file_name().to_str(),
                                Some(
                                    "proc"
                                        | "sys"
                                        | "dev"
                                        | "run"
                                        | "$Recycle.Bin"
                                        | "System Volume Information"
                                )
                            ))
                        && (!e.file_type().is_dir()
                            || !matches!(
                                e.file_name().to_str(),
                                Some("node_modules" | ".git" | "target")
                            )))
            })
        {
            visited += 1;
            if visited > max_entries {
                out.errors.push(format!(
                    "{}: traversal entry limit reached (budget: {max_entries} entries per root)",
                    root.display()
                ));
                break;
            }
            match entry {
                Ok(e) if e.depth() > max_depth => {
                    if !depth_reported {
                        out.errors
                            .push(format!("{}: traversal depth limit reached (budget: {max_depth} levels below root)", root.display()));
                        depth_reported = true;
                    }
                }
                Ok(e) if e.file_type().is_file() => {
                    process(e.path(), out, only, &mut seen_files);
                }
                Err(e) => out.errors.push(e.to_string()),
                _ => (),
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalize_python() {
        assert_eq!(python_name("Foo_Bar..Baz"), "foo-bar-baz");
    }
}

#[cfg(test)]
mod scanner_tests {
    use super::*;
    #[test]
    fn overlapping_roots_and_exclusions_do_not_repeat_observations() {
        let base = std::env::temp_dir().join(format!("radar-overlap-{}", std::process::id()));
        let child = base.join("child");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(child.join("requirements.txt"), "demo==1.2.3\n").unwrap();
        let mut inv = Inventory::default();
        projects(
            &[base.clone(), child.clone(), base.clone()],
            &mut inv,
            &globset::GlobSet::empty(),
            &[],
        );
        assert_eq!(inv.packages.len(), 1);
        assert_eq!(inv.packages.values().next().unwrap().len(), 1);
        let mut limited = Inventory::default();
        projects_bounded(
            std::slice::from_ref(&base),
            &mut limited,
            &globset::GlobSet::empty(),
            &[],
            1,
            32,
            false,
        );
        assert!(!limited.errors.is_empty());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn does_not_follow_symlink_loops_and_reports_denied_directories() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let base = std::env::temp_dir().join(format!("radar-loop-{}", std::process::id()));
        std::fs::create_dir_all(base.join("blocked")).unwrap();
        symlink(&base, base.join("loop")).unwrap();
        std::fs::set_permissions(base.join("blocked"), std::fs::Permissions::from_mode(0o0))
            .unwrap();
        let access_denied = std::fs::read_dir(base.join("blocked")).is_err();
        let mut inv = Inventory::default();
        projects(
            std::slice::from_ref(&base),
            &mut inv,
            &globset::GlobSet::empty(),
            &[],
        );
        if access_denied {
            assert!(!inv.errors.is_empty());
        }
        std::fs::set_permissions(base.join("blocked"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        std::fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn malformed_and_unsupported_inputs_are_reported() {
        let base = std::env::temp_dir().join(format!("radar-bad-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("package-lock.json"), r#"{"lockfileVersion":1}"#).unwrap();
        fs::write(base.join("Cargo.lock"), "not valid TOML = [").unwrap();
        fs::write(base.join("go.mod"), "require (\n example.org/a v1.0.0\n").unwrap();
        fs::write(base.join("requirements.txt"), "demo>=1.0\n").unwrap();
        let mut out = Inventory::default();
        projects(
            std::slice::from_ref(&base),
            &mut out,
            &globset::GlobSet::empty(),
            &[],
        );
        assert_eq!(out.errors.len(), 3);
        assert_eq!(out.skipped.len(), 1);
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn resolves_go_version_replacement_and_marks_local_replacement() {
        let base = std::env::temp_dir().join(format!("radar-go-replace-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let path = base.join("go.mod");
        fs::write(&path, "module example.org/app\nrequire (\n example.org/a v1.0.0\n example.org/b v2.0.0\n)\nreplace (\n example.org/a => example.org/fork v1.1.0\n example.org/b => ../local\n)\n").unwrap();
        let mut out = Inventory::default();
        go(&path, &mut out).unwrap();
        let key = crate::model::Key {
            ecosystem: "Go".into(),
            name: "example.org/fork".into(),
            version: "1.1.0".into(),
        };
        assert!(out.packages.contains_key(&key));
        assert!(out.aliases[&key].contains("example.org/a"));
        assert_eq!(out.skipped.len(), 1);
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn reads_each_project_format_and_identifies_unknown_sources() {
        let base = std::env::temp_dir().join(format!("radar-fixture-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("package-lock.json"),r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"},"node_modules/private":{"version":"1.0.0","resolved":"https://private.example/a"}}}"#).unwrap();
        fs::write(base.join("requirements.txt"), "Requests==2.25.0\n").unwrap();
        fs::write(
            base.join("go.mod"),
            "module example.test/app\nrequire example.test/lib v1.2.3\n",
        )
        .unwrap();
        fs::write(base.join("Cargo.lock"),"version = 3\n[[package]]\nname = 'demo'\nversion = '1.0.0'\nsource = 'registry+https://github.com/rust-lang/crates.io-index'\n").unwrap();
        let mut out = Inventory::default();
        projects(
            std::slice::from_ref(&base),
            &mut out,
            &globset::GlobSet::empty(),
            &[],
        );
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        assert_eq!(out.packages.len(), 4);
        assert_eq!(out.unknown_sources.len(), 2);
        assert_eq!(out.skipped.len(), 1);
        fs::remove_dir_all(base).unwrap();
    }
}
