use crate::model::Inventory;
use std::{
    fs,
    path::{Path, PathBuf},
};

fn go_dir(root: &Path, out: &mut Inventory, exclude: &globset::GlobSet) {
    if exclude.is_match(root) || root.file_name().is_some_and(|n| exclude.is_match(n)) {
        return;
    }
    let entries = match fs::read_dir(root) {
        Ok(v) => v,
        Err(e) => {
            out.errors.push(format!("{}: {e}", root.display()));
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(v) => v,
            Err(e) => {
                out.errors.push(format!("{}: {e}", root.display()));
                continue;
            }
        };
        let path = entry.path();
        if exclude.is_match(&path) || exclude.is_match(entry.file_name()) {
            continue;
        }
        let metadata = match entry.file_type() {
            Ok(v) if v.is_file() => fs::metadata(&path),
            Ok(v) if v.is_symlink() => {
                out.skipped
                    .push(format!("{}: linked Go binary", path.display()));
                continue;
            }
            Ok(_) => continue,
            Err(e) => {
                out.errors.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        let metadata = match metadata {
            Ok(v) => v,
            Err(e) => {
                out.errors.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        if metadata.len() > 128 * 1024 * 1024 {
            out.skipped
                .push(format!("{}: binary exceeds size limit", path.display()));
            continue;
        }
        let data = match fs::read(&path) {
            Ok(v) => v,
            Err(e) => {
                out.errors.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        let Some(binary) = gobin::GoBinary::parse(&data) else {
            out.skipped
                .push(format!("{}: cannot inspect Go binary", path.display()));
            continue;
        };
        let Some(info) = binary.build_info() else {
            out.skipped
                .push(format!("{}: missing Go build information", path.display()));
            continue;
        };
        if let (Some(name), Some(version)) = (info.main_module, info.main_version) {
            if version.starts_with('v') {
                out.add_unknown(
                    "Go",
                    name,
                    version.trim_start_matches('v'),
                    &path.display().to_string(),
                );
            } else {
                out.skipped
                    .push(format!("{}: unversioned Go main module", path.display()));
            }
        }
        for dep in &info.deps {
            let (name, version) = match &dep.replacement {
                Some(replacement) => (replacement.path, replacement.version),
                None => (dep.path, dep.version),
            };
            if let Some(version) = version.filter(|v| v.starts_with('v')) {
                out.add_unknown_alias(
                    "Go",
                    name,
                    version.trim_start_matches('v'),
                    dep.path,
                    &path.display().to_string(),
                );
            } else {
                out.skipped.push(format!(
                    "{}: Go module has no exact version",
                    path.display()
                ));
            }
        }
    }
}

fn npm_dir(root: &Path, out: &mut Inventory, exclude: &globset::GlobSet) {
    if exclude.is_match(root) || root.file_name().is_some_and(|n| exclude.is_match(n)) {
        return;
    }
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            out.errors.push(format!("{}: {e}", root.display()));
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                out.errors.push(format!("{}: {e}", root.display()));
                continue;
            }
        };
        let path = entry.path();
        match entry.file_type() {
            Ok(kind) if kind.is_symlink() => {
                out.skipped
                    .push(format!("{}: linked npm package", path.display()));
                continue;
            }
            Ok(kind) if !kind.is_dir() => continue,
            Ok(_) => (),
            Err(e) => {
                out.errors.push(format!("{}: {e}", path.display()));
                continue;
            }
        }
        if entry.file_name().to_string_lossy().starts_with('@') && path.is_dir() {
            npm_dir(&path, out, exclude);
            continue;
        }
        let metadata = path.join("package.json");
        if !metadata.is_file() {
            continue;
        }
        match fs::read_to_string(&metadata)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        {
            Some(v) => {
                if let (Some(n), Some(ver)) = (
                    v.get("name").and_then(|v| v.as_str()),
                    v.get("version").and_then(|v| v.as_str()),
                ) {
                    out.add_unknown("npm", n, ver, &metadata.display().to_string());
                } else {
                    out.skipped.push(format!(
                        "{}: missing package name or version",
                        metadata.display()
                    ));
                }
            }
            None => out
                .errors
                .push(format!("{}: invalid package metadata", metadata.display())),
        }
    }
}
pub fn collect(
    out: &mut Inventory,
    exclude: &globset::GlobSet,
    only: &[&str],
    mut traversal: crate::discovery::Traversal,
) {
    // Python search roots are not volume roots, even under --all.
    traversal.full_disk = false;
    let enabled = |name| only.is_empty() || only.contains(&name);
    let home =
        std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from);
    if let Some(home) = home {
        let mut roots = vec![
            home.join(".npm-global/lib/node_modules"),
            home.join(".local/lib/node_modules"),
        ];
        if let Some(appdata) = std::env::var_os("APPDATA") {
            roots.push(PathBuf::from(appdata).join("npm/node_modules"));
        }
        if !cfg!(windows) {
            roots.extend([
                PathBuf::from("/usr/local/lib/node_modules"),
                PathBuf::from("/usr/lib/node_modules"),
            ]);
        }
        for root in roots {
            if enabled("npm") {
                npm_dir(&root, out, exclude);
            }
        }
        let cargo = home.join(".cargo/.crates.toml");
        if enabled("crates.io")
            && cargo.is_file()
            && !exclude.is_match(&cargo)
            && !cargo.parent().is_some_and(|p| {
                exclude.is_match(p) || p.file_name().is_some_and(|n| exclude.is_match(n))
            })
        {
            match fs::read_to_string(&cargo)
                .ok()
                .and_then(|s| s.trim_start_matches('\u{feff}').parse::<toml::Value>().ok())
            {
                Some(v) => {
                    if let Some(packages) = v.get("v1").and_then(|v| v.as_table()) {
                        for entry in packages.keys() {
                            let fields: Vec<_> = entry.split_whitespace().collect();
                            if fields.len() >= 3 && fields[2].contains("crates.io-index") {
                                out.add(
                                    "crates.io",
                                    fields[0],
                                    fields[1],
                                    &cargo.display().to_string(),
                                );
                            } else {
                                out.skipped.push(format!(
                                    "{}: unsupported Cargo install source",
                                    cargo.display()
                                ));
                            }
                        }
                    }
                }
                None => out
                    .errors
                    .push(format!("{}: invalid Cargo metadata", cargo.display())),
            }
        }
        let python = if cfg!(windows) {
            home.join("AppData/Roaming/Python")
        } else {
            home.join(".local/lib")
        };
        if enabled("PyPI") && python.is_dir() {
            crate::discovery::projects_bounded(&[python], out, exclude, &["PyPI"], traversal);
        }
        let mut python_roots = std::collections::BTreeSet::new();
        let uv_root = std::env::var_os("UV_TOOL_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                if cfg!(windows) {
                    std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join("uv/data/tools"))
                } else {
                    Some(
                        std::env::var_os("XDG_DATA_HOME")
                            .map(PathBuf::from)
                            .unwrap_or_else(|| home.join(".local/share"))
                            .join("uv/tools"),
                    )
                }
            });
        if let Some(root) = uv_root {
            python_roots.insert(root);
        }
        if cfg!(windows) {
            if let Some(path) = std::env::var_os("PATH") {
                for dir in std::env::split_paths(&path) {
                    if dir.join("python.exe").is_file() {
                        python_roots.insert(dir.join("Lib/site-packages"));
                    }
                }
            }
        } else {
            python_roots.insert(PathBuf::from("/usr/lib/python3/dist-packages"));
            for base in ["/usr/local/lib", "/usr/lib"] {
                if let Ok(entries) = fs::read_dir(base) {
                    for entry in entries.flatten() {
                        if entry.file_name().to_string_lossy().starts_with("python3.") {
                            python_roots.insert(entry.path().join("site-packages"));
                            python_roots.insert(entry.path().join("dist-packages"));
                        }
                    }
                }
            }
        }
        for root in python_roots {
            if enabled("PyPI") && root.is_dir() {
                crate::discovery::projects_bounded(&[root], out, exclude, &["PyPI"], traversal);
            }
        }
        let go_bin = std::env::var_os("GOBIN")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::var_os("GOPATH")
                    .and_then(|p| std::env::split_paths(&p).next())
                    .unwrap_or_else(|| home.join("go"))
                    .join("bin")
            });
        if enabled("Go") && go_bin.is_dir() {
            go_dir(&go_bin, out, exclude);
        }
    } else {
        out.errors.push("Cannot locate user home directory".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_global_npm_and_reports_unknown_origin() {
        let root = std::env::temp_dir().join(format!("radar-global-npm-{}", std::process::id()));
        let pkg = root.join("@scope/demo");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(
            pkg.join("package.json"),
            r#"{"name":"@scope/demo","version":"1.0.0"}"#,
        )
        .unwrap();
        let mut inv = Inventory::default();
        npm_dir(&root, &mut inv, &globset::GlobSet::empty());
        assert_eq!(inv.packages.len(), 1);
        assert_eq!(inv.unknown_sources.len(), 1);
        fs::remove_dir_all(root).unwrap();
    }
}
