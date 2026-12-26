use crate::model::Key;
use reqwest::blocking::Client;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::{Duration, Instant},
};

pub struct Provider {
    client: Client,
    base: String,
}
impl Provider {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            client: Client::builder()
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .user_agent("radar-cve/0.1")
                .build()
                .map_err(|e| e.to_string())?,
            base: "https://api.osv.dev/v1".into(),
        })
    }
    fn request(&self, path: &str, data: Option<&Value>) -> Result<Value, String> {
        let url = format!("{}{path}", self.base);
        for attempt in 0..3 {
            let request = if let Some(body) = data {
                self.client.post(&url).json(body)
            } else {
                self.client.get(&url)
            };
            match request.send() {
                Ok(response) if response.status().is_success() => {
                    let mut bytes = Vec::new();
                    response
                        .take(16 * 1024 * 1024 + 1)
                        .read_to_end(&mut bytes)
                        .map_err(|_| "Failed to read OSV response".to_string())?;
                    if bytes.len() > 16 * 1024 * 1024 {
                        return Err("OSV response exceeds size limit".into());
                    }
                    return serde_json::from_slice(&bytes)
                        .map_err(|e| format!("Invalid OSV response: {e}"));
                }
                Ok(response)
                    if (response.status().as_u16() == 429
                        || response.status().is_server_error())
                        && attempt < 2 =>
                {
                    let retry_after = response
                        .headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<u64>().ok());
                    let delay = retry_after.unwrap_or(1 << attempt);
                    if delay > 30 {
                        return Err("OSV requested a retry after more than 30 seconds".into());
                    }
                    std::thread::sleep(Duration::from_secs(delay));
                }
                Ok(response) => return Err(format!("OSV returned HTTP {}", response.status())),
                Err(_) if attempt < 2 => std::thread::sleep(Duration::from_secs(1 << attempt)),
                Err(_) => return Err("OSV request failed or timed out".into()),
            }
        }
        Err("OSV request failed".into())
    }
    pub fn query(
        &self,
        keys: &[Key],
        found: &mut BTreeMap<Key, BTreeSet<String>>,
    ) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(300);
        for chunk in keys.chunks(200) {
            let mut pending: Vec<(Key, Option<String>)> =
                chunk.iter().cloned().map(|k| (k, None)).collect();
            let mut seen_tokens = BTreeSet::new();
            while !pending.is_empty() {
                if Instant::now() >= deadline {
                    return Err("OSV query deadline exceeded".into());
                }
                let queries: Vec<_> = pending.iter().map(|(k,token)| {
                    let mut q = json!({"package":{"ecosystem":k.ecosystem,"name":k.name},"version":k.version});
                    if let Some(token) = token { q["page_token"] = json!(token); } q
                }).collect();
                let value = self.request("/querybatch", Some(&json!({"queries":queries})))?;
                let results = value
                    .get("results")
                    .and_then(Value::as_array)
                    .ok_or("OSV response missing results")?;
                if results.len() != pending.len() {
                    return Err("OSV returned incomplete batch".into());
                }
                let mut next = Vec::new();
                for ((key, _), row) in pending.into_iter().zip(results) {
                    if !row.is_object() {
                        return Err("Invalid OSV result item".into());
                    }
                    let ids = found.entry(key.clone()).or_default();
                    if let Some(vulns) = row.get("vulns") {
                        for v in vulns.as_array().ok_or("Invalid OSV vulnerabilities")? {
                            ids.insert(
                                v.get("id")
                                    .and_then(Value::as_str)
                                    .ok_or("OSV advisory missing id")?
                                    .to_owned(),
                            );
                        }
                    }
                    if row.get("next_page_token").is_some_and(|v| !v.is_string()) {
                        return Err("Invalid OSV pagination token".into());
                    }
                    if let Some(token) = row.get("next_page_token").and_then(Value::as_str) {
                        if seen_tokens.len() >= 1000 {
                            return Err("OSV pagination limit exceeded".into());
                        }
                        if !seen_tokens.insert((key.clone(), token.to_string())) {
                            return Err("OSV repeated pagination token".into());
                        }
                        next.push((key, Some(token.into())));
                    }
                }
                pending = next;
            }
        }
        Ok(())
    }
    pub fn details(&self, id: &str) -> Result<Value, String> {
        if id.is_empty()
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err("Invalid OSV advisory id".into());
        }
        self.request(&format!("/vulns/{id}"), None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };
    fn mock_server(responses: Vec<&'static str>) -> (Provider, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut requests = Vec::new();
            for body in responses {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut data = Vec::new();
                let mut buffer = [0; 4096];
                loop {
                    let n = stream.read(&mut buffer).unwrap();
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buffer[..n]);
                    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header = String::from_utf8_lossy(&data[..pos]);
                        let length = header
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .and_then(|v| v.parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if data.len() >= pos + 4 + length {
                            break;
                        }
                    }
                }
                requests.push(String::from_utf8(data).unwrap());
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();
            }
            requests
        });
        let provider = Provider {
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            base: format!("http://{address}"),
        };
        (provider, server)
    }
    #[test]
    fn retries_rate_limited_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for response in [
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"results\":[{}]}",
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer).unwrap();
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        let provider = Provider {
            client: Client::builder().no_proxy().build().unwrap(),
            base: format!("http://{address}"),
        };
        let key = Key {
            ecosystem: "npm".into(),
            name: "public".into(),
            version: "1.0.0".into(),
        };
        let mut found = BTreeMap::new();
        provider
            .query(std::slice::from_ref(&key), &mut found)
            .unwrap();
        assert!(found[&key].is_empty());
        server.join().unwrap();
    }

    #[test]
    fn end_to_end_finding_unknown_fix_and_zero_matches() {
        let advisory = r#"{"id":"GHSA-demo","aliases":["CVE-2020-0001"],"affected":[{"package":{"ecosystem":"npm","name":"public"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]}"#;
        let (provider, server) = mock_server(vec![
            r#"{"results":[{},{"vulns":[{"id":"GHSA-demo"}]}]}"#,
            advisory,
            r#"{"results":[{}]}"#,
        ]);
        let mut inventory = crate::model::Inventory::default();
        inventory.add("npm", "public", "1.0.0", "/private-path/project");
        inventory.add("npm", "no-findings", "9.0.0", "/private-path/project");
        inventory.add_alias(
            "npm",
            "secret",
            "1.0.0",
            "@private/alias",
            "/private-path/project",
        );
        let filter = crate::patterns(&["@private/*".into()]).unwrap();
        crate::filter_inventory(&mut inventory, &[], &filter, false);
        let keys: Vec<_> = inventory.packages.keys().cloned().collect();
        // Sorted order puts no-findings first.
        let responses = crate::analyze(
            &mut inventory,
            &keys,
            crate::Severity::All,
            &provider,
            &Default::default(),
        );
        let requests = server.join().unwrap();
        assert!(
            requests
                .iter()
                .all(|r| !r.contains("private-path") && !r.contains("secret"))
        );
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0].suggested_version.as_deref(), Some("1.0.1"));
        assert!(inventory.errors.is_empty());
        let (provider, server) = mock_server(vec![
            r#"{"results":[{"vulns":[{"id":"GHSA-unknown"}]}]}"#,
            r#"{"id":"GHSA-unknown"}"#,
        ]);
        let mut unknown = crate::model::Inventory::default();
        unknown.add("npm", "public", "1.0.0", "/private-path/project");
        let keys: Vec<_> = unknown.packages.keys().cloned().collect();
        let results = crate::analyze(
            &mut unknown,
            &keys,
            crate::Severity::All,
            &provider,
            &Default::default(),
        );
        assert_eq!(results.len(), 1);
        assert!(results[0].suggested_version.is_none());
        server.join().unwrap();
    }
    #[test]
    fn end_to_end_interrupted_page_keeps_confirmed_finding_without_upgrade() {
        let (provider, server) = mock_server(vec![
            r#"{"results":[{"vulns":[{"id":"GHSA-partial"}],"next_page_token":"next"}]}"#,
            r#"{"results":[]}"#,
            r#"{"id":"GHSA-partial","affected":[{"package":{"ecosystem":"npm","name":"public"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.1.0"}]}]}]}"#,
        ]);
        let mut inv = crate::model::Inventory::default();
        inv.add("npm", "public", "1.0.0", "/private-path/project");
        let keys: Vec<_> = inv.packages.keys().cloned().collect();
        let results = crate::analyze(
            &mut inv,
            &keys,
            crate::Severity::All,
            &provider,
            &Default::default(),
        );
        assert!(!inv.errors.is_empty());
        assert_eq!(results.len(), 1);
        assert!(results[0].suggested_version.is_none());
        server.join().unwrap();
    }
    #[test]
    #[ignore = "contacts the public OSV API"]
    fn live_public_fixture() {
        let provider = Provider::new().unwrap();
        let key = Key {
            ecosystem: "npm".into(),
            name: "lodash".into(),
            version: "4.17.20".into(),
        };
        let mut found = BTreeMap::new();
        provider
            .query(std::slice::from_ref(&key), &mut found)
            .unwrap();
        assert!(!found[&key].is_empty());
        let id = found[&key].iter().next().unwrap();
        assert_eq!(provider.details(id).unwrap()["id"], *id);
    }
    #[test]
    fn retains_confirmed_matches_if_a_following_page_is_invalid() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for body in [
                r#"{"results":[{"vulns":[{"id":"GHSA-one"}],"next_page_token":"next"}]}"#,
                r#"{"results":[]}"#,
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut data = [0; 8192];
                let _ = stream.read(&mut data).unwrap();
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();
            }
        });
        let provider = Provider {
            client: Client::builder().no_proxy().build().unwrap(),
            base: format!("http://{address}"),
        };
        let key = Key {
            ecosystem: "npm".into(),
            name: "public-package".into(),
            version: "1.0.0".into(),
        };
        let mut found = BTreeMap::new();
        assert!(
            provider
                .query(std::slice::from_ref(&key), &mut found)
                .is_err()
        );
        assert!(found[&key].contains("GHSA-one"));
        server.join().unwrap();
    }
    #[test]
    fn paginates_without_sending_local_paths() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for page in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buf[..n]);
                    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header = String::from_utf8_lossy(&data[..pos]);
                        let len = header
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .and_then(|n| n.parse::<usize>().ok())
                            })
                            .unwrap();
                        if data.len() >= pos + 4 + len {
                            break;
                        }
                    }
                }
                let text = String::from_utf8(data).unwrap();
                assert!(!text.contains("secret-path"));
                assert!(!text.contains("private-package"));
                assert!(text.contains("public-package"));
                if page == 1 {
                    assert!(text.contains("next-token"));
                }
                let body = if page == 0 {
                    r#"{"results":[{"vulns":[{"id":"GHSA-one"}],"next_page_token":"next-token"}]}"#
                } else {
                    r#"{"results":[{"vulns":[{"id":"GHSA-two"}]}]}"#
                };
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();
            }
        });
        let provider = Provider {
            client: Client::builder().no_proxy().build().unwrap(),
            base: format!("http://{address}"),
        };
        let key = Key {
            ecosystem: "npm".into(),
            name: "public-package".into(),
            version: "1.0.0".into(),
        };
        let mut inventory = crate::model::Inventory::default();
        inventory.add("npm", "public-package", "1.0.0", "/secret-path");
        inventory.add_alias(
            "npm",
            "private-package",
            "1.0.0",
            "@private/alias",
            "/secret-path",
        );
        let excluded = crate::patterns(&["@private/*".to_string()]).unwrap();
        crate::filter_inventory(&mut inventory, &[], &excluded, false);
        let keys: Vec<_> = inventory.packages.keys().cloned().collect();
        let mut results = BTreeMap::new();
        provider.query(&keys, &mut results).unwrap();
        assert_eq!(results[&key].len(), 2);
        server.join().unwrap();
    }
}
