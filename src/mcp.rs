use crate::model::Inventory;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub fn read_config(path: &Path, out: &mut Inventory) -> Result<(), String> {
    let text = crate::discovery::read(path)?;
    let data: Value = if path.extension().is_some_and(|ext| ext == "toml") {
        let doc = text
            .parse::<toml::Value>()
            .map_err(|_| "invalid MCP TOML")?;
        serde_json::to_value(doc).map_err(|_| "invalid MCP TOML")?
    } else {
        serde_json::from_str(&text).map_err(|_| "invalid MCP JSON")?
    };
    let servers = data
        .get("mcpServers")
        .or_else(|| data.get("mcp_servers"))
        .or_else(|| data.get("servers"));
    let Some(servers) = servers else {
        return Ok(());
    };
    let Some(servers) = servers.as_object() else {
        return Err("MCP server map is invalid".into());
    };
    for server in servers.values() {
        let Some(obj) = server.as_object() else {
            out.skipped
                .push(format!("{}: invalid MCP server", path.display()));
            continue;
        };
        let command = obj.get("command").and_then(Value::as_str).unwrap_or("");
        let base = command
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .trim_end_matches(".cmd")
            .trim_end_matches(".exe");
        let args = obj.get("args").and_then(Value::as_array);
        let Some(args) = args else {
            out.skipped.push(format!(
                "{}: remote or unsupported MCP server",
                path.display()
            ));
            continue;
        };
        if !matches!(base, "npx" | "uvx") {
            out.skipped
                .push(format!("{}: unsupported MCP command", path.display()));
            continue;
        }
        let mut package = None;
        for arg in args {
            let Some(arg) = arg.as_str() else {
                break;
            };
            if matches!(arg, "-y" | "--yes" | "--no-install") {
                continue;
            }
            if arg.starts_with('-') {
                break;
            }
            package = Some(arg);
            break;
        }
        let parsed = if base == "npx" {
            package
                .and_then(|s| s.rsplit_once('@'))
                .filter(|(name, version)| {
                    crate::lockfiles::valid_npm_name(name)
                        && semver::Version::parse(version).is_ok()
                })
                .map(|(name, version)| ("npm", name, version))
        } else {
            package
                .and_then(|s| s.split_once("=="))
                .filter(|(name, version)| {
                    regex::Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
                        .unwrap()
                        .is_match(name)
                        && version.parse::<pep440_rs::Version>().is_ok()
                })
                .map(|(name, version)| ("PyPI", name, version))
        };
        if let Some((ecosystem, name, version)) = parsed {
            let name = if ecosystem == "PyPI" {
                crate::discovery::python_name(name)
            } else {
                name.to_string()
            };
            out.add_unknown(ecosystem, &name, version, &path.display().to_string());
            out.mcp_keys.insert(crate::model::Key {
                ecosystem: ecosystem.into(),
                name,
                version: version.into(),
            });
        } else {
            out.skipped.push(format!(
                "{}: MCP package is unpinned or unsupported",
                path.display()
            ));
        }
    }
    Ok(())
}

pub fn global_configs() -> Vec<PathBuf> {
    let Some(home) =
        std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)
    else {
        return Vec::new();
    };
    let config = std::env::var_os("APPDATA")
        .or_else(|| std::env::var_os("XDG_CONFIG_HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));
    vec![
        home.join(".codex/config.toml"),
        home.join(".cursor/mcp.json"),
        home.join(".claude.json"),
        config.join("Claude/claude_desktop_config.json"),
        config.join("Code/User/mcp.json"),
    ]
}

pub fn global(out: &mut Inventory, exclude: &globset::GlobSet) {
    for path in global_configs() {
        if !path.is_file()
            || exclude.is_match(&path)
            || path.parent().is_some_and(|p| exclude.is_match(p))
        {
            continue;
        }
        if let Err(e) = read_config(&path, out) {
            out.errors.push(format!("{}: {e}", path.display()));
        }
    }
}
