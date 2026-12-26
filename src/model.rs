use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub struct Key {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
}

#[derive(Default, Serialize)]
pub struct Inventory {
    #[serde(skip)]
    pub directories_read: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    pub cache_dirs_pruned: usize,
    pub packages: BTreeMap<Key, Vec<String>>,
    pub skipped: Vec<String>,
    pub errors: Vec<String>,
    pub unknown_sources: BTreeSet<Key>,
    pub aliases: BTreeMap<Key, BTreeSet<String>>,
    pub mcp_keys: BTreeSet<Key>,
}

impl Inventory {
    pub fn add(&mut self, ecosystem: &str, name: &str, version: &str, origin: &str) {
        let valid = if ecosystem == "PyPI" {
            version.parse::<pep440_rs::Version>().is_ok()
        } else {
            semver::Version::parse(version).is_ok()
        };
        let valid_name = match ecosystem {
            "npm" => crate::lockfiles::valid_npm_name(name),
            "PyPI" | "crates.io" => {
                static NAME: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
                NAME.get_or_init(|| regex::Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*$").unwrap())
                    .is_match(name)
            }
            "Go" => {
                !name.is_empty()
                    && !name.starts_with('/')
                    && !name.starts_with('.')
                    && !name.contains("..")
                    && name.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'/' | b'.' | b'-' | b'_' | b'~' | b'+')
                    })
            }
            _ => false,
        };
        if !valid_name || !valid {
            self.skipped.push(format!(
                "{origin}: invalid {ecosystem} package name or version"
            ));
            return;
        }
        let key = Key {
            ecosystem: ecosystem.into(),
            name: name.into(),
            version: version.into(),
        };
        let origins = self.packages.entry(key).or_default();
        if !origins.iter().any(|p| p == origin) {
            origins.push(origin.into());
        }
    }

    pub fn add_unknown(&mut self, ecosystem: &str, name: &str, version: &str, origin: &str) {
        self.add(ecosystem, name, version, origin);
        self.unknown_sources.insert(Key {
            ecosystem: ecosystem.into(),
            name: name.into(),
            version: version.into(),
        });
    }

    pub fn add_alias(
        &mut self,
        ecosystem: &str,
        name: &str,
        version: &str,
        alias: &str,
        origin: &str,
    ) {
        self.add(ecosystem, name, version, origin);
        let key = Key {
            ecosystem: ecosystem.into(),
            name: name.into(),
            version: version.into(),
        };
        self.aliases.entry(key).or_default().insert(alias.into());
    }

    pub fn add_unknown_alias(
        &mut self,
        ecosystem: &str,
        name: &str,
        version: &str,
        alias: &str,
        origin: &str,
    ) {
        self.add_alias(ecosystem, name, version, alias, origin);
        self.unknown_sources.insert(Key {
            ecosystem: ecosystem.into(),
            name: name.into(),
            version: version.into(),
        });
    }
}
