use crate::model::Inventory;
use std::path::Path;

pub fn valid_npm_name(name: &str) -> bool {
    static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PATTERN
        .get_or_init(|| regex::Regex::new(r"^(?:@[a-z0-9._~-]+/)?[a-z0-9._~-]+$").unwrap())
        .is_match(name)
}
fn npm_identity(raw: &str) -> Option<(&str, &str)> {
    let base = raw.split('(').next()?;
    let (name, version) = base.rsplit_once('@')?;
    let version = version.strip_prefix("npm:").unwrap_or(version);
    if !valid_npm_name(name) || semver::Version::parse(version).is_err() {
        return None;
    }
    Some((name, version))
}

pub fn pnpm(path: &Path, out: &mut Inventory) -> Result<(), String> {
    let doc: serde_yaml::Value =
        serde_yaml::from_str(&crate::discovery::read(path)?).map_err(|_| "invalid pnpm YAML")?;
    let version = doc
        .get("lockfileVersion")
        .ok_or("pnpm lockfile version missing")?;
    let version = version
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| version.as_f64().map(|n| n.to_string()).unwrap_or_default());
    if version != "9.0" && version != "9" {
        return Err("unsupported pnpm lockfile version".into());
    }
    let packages = doc
        .get("packages")
        .and_then(|v| v.as_mapping())
        .ok_or("pnpm packages missing")?;
    for (entry, metadata) in packages {
        let Some(raw) = entry.as_str() else {
            out.skipped
                .push(format!("{}: invalid pnpm package", path.display()));
            continue;
        };
        let Some((name, version)) = npm_identity(raw) else {
            out.skipped
                .push(format!("{}: unsupported pnpm package", path.display()));
            continue;
        };
        let resolution = metadata.get("resolution");
        if resolution.and_then(|r| r.get("type")).is_some()
            || resolution
                .and_then(|r| r.get("tarball"))
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.starts_with("https://registry.npmjs.org/"))
        {
            out.skipped
                .push(format!("{}: non-registry pnpm package", path.display()));
            continue;
        }
        out.add_unknown("npm", name, version, &path.display().to_string());
    }
    Ok(())
}

pub fn uv(path: &Path, out: &mut Inventory) -> Result<(), String> {
    let doc: toml::Value = crate::discovery::read(path)?
        .parse::<toml::Value>()
        .map_err(|_| "invalid uv TOML")?;
    if doc.get("version").and_then(|v| v.as_integer()) != Some(1) {
        return Err("unsupported uv lockfile version".into());
    }
    let packages = doc
        .get("package")
        .and_then(|v| v.as_array())
        .ok_or("uv packages missing")?;
    for package in packages {
        let (Some(name), Some(version)) = (
            package.get("name").and_then(|v| v.as_str()),
            package.get("version").and_then(|v| v.as_str()),
        ) else {
            out.skipped
                .push(format!("{}: uv package missing version", path.display()));
            continue;
        };
        let registry = package
            .get("source")
            .and_then(|s| s.get("registry"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if registry.trim_end_matches('/') != "https://pypi.org/simple" {
            out.skipped.push(format!(
                "{}: uv package uses unsupported source",
                path.display()
            ));
            continue;
        }
        out.add(
            "PyPI",
            &crate::discovery::python_name(name),
            version,
            &path.display().to_string(),
        );
    }
    Ok(())
}

/// Read locked package identities without resolving groups, markers or repositories.
pub fn poetry(path: &Path, out: &mut Inventory) -> Result<(), String> {
    let doc: toml::Value = toml::from_str(&crate::discovery::read(path)?)
        .map_err(|_| "invalid Poetry lockfile TOML")?;
    if doc
        .get("metadata")
        .and_then(|metadata| metadata.get("lock-version"))
        .and_then(toml::Value::as_str)
        != Some("2.1")
    {
        return Err("unsupported Poetry lockfile version".into());
    }
    let packages = doc
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or("Poetry package list missing")?;
    let origin = path.display().to_string();
    for package in packages {
        let name = package.get("name").and_then(toml::Value::as_str);
        let version = package.get("version").and_then(toml::Value::as_str);
        let (Some(name), Some(version)) = (name, version) else {
            out.skipped
                .push(format!("{origin}: Poetry package missing name or version"));
            continue;
        };
        if !valid_pypi_name(name) || version.parse::<pep440_rs::Version>().is_err() {
            out.skipped
                .push(format!("{origin}: invalid Poetry package name or version"));
            continue;
        }
        let name = crate::discovery::python_name(name);
        match package.get("source") {
            None => out.add_unknown("PyPI", &name, version, &origin),
            Some(source)
                if source.get("type").and_then(toml::Value::as_str) == Some("legacy")
                    && source
                        .get("url")
                        .and_then(toml::Value::as_str)
                        .is_some_and(|url| {
                            url.trim_end_matches('/') == "https://pypi.org/simple"
                        }) =>
            {
                out.add("PyPI", &name, version, &origin);
            }
            Some(_) => out
                .skipped
                .push(format!("{origin}: Poetry package uses unsupported source")),
        }
    }
    Ok(())
}

fn valid_pypi_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
}

pub fn bun(path: &Path, out: &mut Inventory) -> Result<(), String> {
    let doc: serde_json::Value =
        json5::from_str(&crate::discovery::read(path)?).map_err(|_| "invalid bun text lockfile")?;
    if !matches!(
        doc.get("lockfileVersion").and_then(|v| v.as_u64()),
        Some(0..=1)
    ) {
        return Err("unsupported bun lockfile version".into());
    }
    let packages = doc
        .get("packages")
        .and_then(|v| v.as_object())
        .ok_or("bun packages missing")?;
    for (alias, entry) in packages {
        let Some(fields) = entry.as_array() else {
            out.skipped
                .push(format!("{}: unsupported bun package", path.display()));
            continue;
        };
        let Some((name, version)) = fields
            .first()
            .and_then(|v| v.as_str())
            .and_then(npm_identity)
        else {
            out.skipped
                .push(format!("{}: non-registry bun package", path.display()));
            continue;
        };
        let source = fields.get(1).and_then(|v| v.as_str()).unwrap_or("");
        if !source.is_empty() && !source.starts_with("https://registry.npmjs.org/") {
            out.skipped
                .push(format!("{}: non-public bun source", path.display()));
            continue;
        }
        out.add_unknown_alias("npm", name, version, alias, &path.display().to_string());
    }
    Ok(())
}

pub fn yarn(path: &Path, out: &mut Inventory) -> Result<(), String> {
    let text = crate::discovery::read(path)?;
    if !text.lines().any(|l| l.trim() == "# yarn lockfile v1") {
        return Err("unsupported Yarn lockfile format".into());
    }
    let mut names: Vec<String> = Vec::new();
    let mut version: Option<String> = None;
    let mut source: Option<String> = None;
    for line in text.lines().chain(std::iter::once("__end__:")) {
        if !line.starts_with(char::is_whitespace) && !line.starts_with('#') && line.ends_with(':') {
            if !names.is_empty() {
                match (&version, &source) {
                    (_, Some(url))
                        if !url.starts_with("https://registry.yarnpkg.com/")
                            && !url.starts_with("https://registry.npmjs.org/") =>
                    {
                        out.skipped
                            .push(format!("{}: non-public Yarn source", path.display()))
                    }
                    (Some(version), _) if names.windows(2).all(|w| w[0] == w[1]) => {
                        out.add_unknown("npm", &names[0], version, &path.display().to_string())
                    }
                    _ => out
                        .skipped
                        .push(format!("{}: unresolved Yarn package", path.display())),
                }
            }
            names.clear();
            version = None;
            source = None;
            for descriptor in line.trim_end_matches(':').split(", ") {
                let descriptor = descriptor.trim().trim_matches('"').trim_matches('\'');
                if descriptor.contains("@npm:") {
                    out.skipped
                        .push(format!("{}: Yarn alias requires review", path.display()));
                    continue;
                }
                if let Some((name, _)) = descriptor.rsplit_once('@')
                    && valid_npm_name(name)
                {
                    names.push(name.to_string());
                }
            }
        } else if let Some(value) = line.trim().strip_prefix("version ") {
            let value = value.trim().trim_matches('"').trim_matches('\'');
            if semver::Version::parse(value).is_ok() {
                version = Some(value.to_string());
            }
        } else if let Some(value) = line.trim().strip_prefix("resolved ") {
            source = Some(
                value
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_supported_formats_and_rejects_unsafe_sources() {
        let root = std::env::temp_dir().join(format!("radar-lockfiles-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let pn = root.join("pnpm-lock.yaml");
        std::fs::write(&pn,"lockfileVersion: '9.0'\npackages:\n  '@scope/pkg@1.2.3':\n    resolution: {integrity: sha512-test}\n  'private@1.0.0':\n    resolution: {tarball: 'https://private.test/x'}\n").unwrap();
        let uvfile = root.join("uv.lock");
        std::fs::write(&uvfile,"version = 1\n[[package]]\nname = 'Example_Pkg'\nversion = '2.1'\nsource = {registry='https://pypi.org/simple'}\n").unwrap();
        let bunfile = root.join("bun.lock");
        std::fs::write(
            &bunfile,
            r#"{"lockfileVersion":1,"packages":{"alias":["actual@1.0.0","",{}, "sha512-test"],}}"#,
        )
        .unwrap();
        let yarnfile = root.join("yarn.lock");
        std::fs::write(
            &yarnfile,
            "# yarn lockfile v1\n\nfoo@^1.0.0:\n  version \"1.2.3\"\nprivate@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://private.test/archive\"\n",
        )
        .unwrap();
        let mut inv = Inventory::default();
        pnpm(&pn, &mut inv).unwrap();
        uv(&uvfile, &mut inv).unwrap();
        bun(&bunfile, &mut inv).unwrap();
        yarn(&yarnfile, &mut inv).unwrap();
        assert_eq!(inv.packages.len(), 4);
        assert!(
            inv.packages
                .keys()
                .any(|k| k.name == "example-pkg" && k.ecosystem == "PyPI")
        );
        assert!(inv.packages.keys().any(|k| k.name == "@scope/pkg"));
        assert!(inv.packages.keys().any(|k| k.name == "actual"));
        assert!(inv.packages.keys().all(|k| k.name != "private"));
        assert_eq!(inv.skipped.len(), 2);
        assert!(npm_identity("alias@npm:real@1.0.0").is_none());
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn rejects_unsupported_versions() {
        let root = std::env::temp_dir().join(format!("radar-lock-bad-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("pnpm-lock.yaml");
        std::fs::write(&path, "lockfileVersion: '8.0'\npackages: {}\n").unwrap();
        assert!(pnpm(&path, &mut Inventory::default()).is_err());
        std::fs::write(&path, "__metadata:\n  version: 8\n").unwrap();
        assert!(yarn(&path, &mut Inventory::default()).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
