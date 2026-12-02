//! Reading GitHub. Logic never talks to GitHub directly: it asks an [`Api`].
//! The real one ([`Gh`]) runs `gh api` with whatever token the workflow gives
//! it (the job's read-only GITHUB_TOKEN); tests use recorded synthetic
//! responses ([`Recorded`]) and never touch the network.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// One response: the HTTP status and the JSON body (a string if it was not JSON).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resp {
    pub status: u16,
    pub body: Value,
}

impl Resp {
    pub fn ok(&self) -> bool {
        self.status == 200
    }
}

pub trait Api {
    /// GET `path` (relative to the API root, query string included).
    fn get(&self, path: &str) -> Result<Resp, String>;
}

/// GET every page of a list endpoint. `items_key` is the array's key in an
/// object response (`check_runs`), or empty when the response is the array.
/// Fails closed on any non-200 page.
pub fn get_all(api: &dyn Api, path: &str, items_key: &str) -> Result<Vec<Value>, String> {
    const PER_PAGE: usize = 100;
    const MAX_PAGES: usize = 200;
    let sep = if path.contains('?') { '&' } else { '?' };
    let mut out = Vec::new();
    for page in 1..=MAX_PAGES {
        let r = api.get(&format!("{path}{sep}per_page={PER_PAGE}&page={page}"))?;
        if !r.ok() {
            return Err(format!("GET {path} page {page}: HTTP {}", r.status));
        }
        let items = if items_key.is_empty() {
            r.body.as_array()
        } else {
            r.body.get(items_key).and_then(Value::as_array)
        }
        .ok_or_else(|| format!("GET {path}: expected a list"))?;
        out.extend(items.iter().cloned());
        if items.len() < PER_PAGE {
            return Ok(out);
        }
    }
    Err(format!("GET {path}: more than {MAX_PAGES} pages"))
}

/// `gh api -i`: status line, headers, blank line, body. Thin glue, no logic.
pub struct Gh;

impl Api for Gh {
    fn get(&self, path: &str) -> Result<Resp, String> {
        let out = std::process::Command::new("gh")
            .args([
                "api",
                "-i",
                "-H",
                "Accept: application/vnd.github+json",
                path,
            ])
            .output()
            .map_err(|e| format!("cannot run gh: {e}"))?;
        parse_include(&String::from_utf8_lossy(&out.stdout))
            .map_err(|e| format!("gh api {path}: {e}"))
    }
}

/// Parse `gh api -i` output.
pub fn parse_include(text: &str) -> Result<Resp, String> {
    let text = text.replace("\r\n", "\n");
    let (head, body) = text.split_once("\n\n").unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("no HTTP status line")?;
    let body =
        serde_json::from_str(body).unwrap_or_else(|_| Value::String(body.trim().to_string()));
    Ok(Resp { status, body })
}

/// Recorded responses keyed by exact path (tests, and `collect` output files).
#[derive(Default)]
pub struct Recorded {
    pub map: BTreeMap<String, Resp>,
}

impl Recorded {
    pub fn with(mut self, path: &str, status: u16, body: Value) -> Recorded {
        self.map.insert(path.to_string(), Resp { status, body });
        self
    }
}

impl Api for Recorded {
    fn get(&self, path: &str) -> Result<Resp, String> {
        self.map
            .get(path)
            .cloned()
            .ok_or_else(|| format!("no recorded response for {path}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn include_output_parses_status_and_body() {
        let r =
            parse_include("HTTP/2.0 403 Forbidden\r\nX: y\r\n\r\n{\"message\":\"no\"}").unwrap();
        assert_eq!(r.status, 403);
        assert_eq!(r.body["message"], "no");
        let r = parse_include("HTTP/2.0 200 OK\n\n[]").unwrap();
        assert!(r.ok() && r.body == json!([]));
        let r = parse_include("HTTP/2.0 502 Bad Gateway\n\nupstream down\n").unwrap();
        assert_eq!(r.body, json!("upstream down"));
        assert!(parse_include("garbage").is_err());
    }

    #[test]
    fn get_all_follows_pages_and_fails_closed() {
        let page1: Vec<Value> = (0..100).map(|i| json!({ "i": i })).collect();
        let api = Recorded::default()
            .with("x?per_page=100&page=1", 200, Value::Array(page1))
            .with("x?per_page=100&page=2", 200, json!([{ "i": 100 }]))
            .with(
                "y?a=1&per_page=100&page=1",
                200,
                json!({ "runs": [{ "i": 1 }] }),
            )
            .with("z?per_page=100&page=1", 500, json!({}))
            .with("w?per_page=100&page=1", 200, json!({ "nope": 1 }));
        assert_eq!(get_all(&api, "x", "").unwrap().len(), 101);
        assert_eq!(get_all(&api, "y?a=1", "runs").unwrap().len(), 1);
        assert!(get_all(&api, "z", "").unwrap_err().contains("HTTP 500"));
        assert!(
            get_all(&api, "w", "runs")
                .unwrap_err()
                .contains("expected a list")
        );
        assert!(get_all(&api, "missing", "").is_err());
    }
}
