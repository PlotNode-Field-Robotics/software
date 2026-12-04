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
    /// The `Link` header (cursor pagination), when there was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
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
/// Fails closed on any non-200 page, and when a page says the list has more
/// items (`total_count`) than the pages gave: GitHub's filtered workflow-run
/// lists stop at 1,000 results and then answer with a short page.
pub fn get_all(api: &dyn Api, path: &str, items_key: &str) -> Result<Vec<Value>, String> {
    const PER_PAGE: usize = 100;
    const MAX_PAGES: usize = 200;
    let sep = if path.contains('?') { '&' } else { '?' };
    let mut out = Vec::new();
    let mut total: u64 = 0;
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
        total = total.max(r.body["total_count"].as_u64().unwrap_or(0));
        if items.len() < PER_PAGE {
            if total > out.len() as u64 {
                return Err(format!(
                    "GET {path}: GitHub reports {total} results but its pages gave {} (a capped or cut-off list)",
                    out.len()
                ));
            }
            return Ok(out);
        }
    }
    Err(format!("GET {path}: more than {MAX_PAGES} pages"))
}

/// The `rel="next"` target of a `Link` header, as a path relative to the
/// API root (`https://api.github.com/` stripped). None: the last page.
pub fn next_link(link: &str) -> Option<String> {
    link.split(',').find_map(|part| {
        let (url, rel) = part.split_once(';')?;
        if rel.trim() != "rel=\"next\"" {
            return None;
        }
        let url = url.trim().strip_prefix('<')?.strip_suffix('>')?;
        url.strip_prefix("https://api.github.com/")
            .map(str::to_string)
    })
}

/// GET every page of a cursor-paginated list (the response is the array),
/// following `Link: rel="next"`. Fails closed on any non-200 page or a next
/// link that leaves the API.
pub fn get_all_cursor(api: &dyn Api, path: &str) -> Result<Vec<Value>, String> {
    const MAX_PAGES: usize = 200;
    let sep = if path.contains('?') { '&' } else { '?' };
    let mut next = format!("{path}{sep}per_page=100");
    let mut out = Vec::new();
    for _ in 0..MAX_PAGES {
        let r = api.get(&next)?;
        if !r.ok() {
            return Err(format!("GET {path}: HTTP {}", r.status));
        }
        let items = r
            .body
            .as_array()
            .ok_or_else(|| format!("GET {path}: expected a list"))?;
        out.extend(items.iter().cloned());
        match r.link.as_deref() {
            Some(l) if l.contains("rel=\"next\"") => {
                next = next_link(l).ok_or_else(|| format!("GET {path}: unusable next link"))?;
            }
            _ => return Ok(out),
        }
    }
    Err(format!("GET {path}: more than {MAX_PAGES} pages"))
}

/// `gh api -i`: status line, headers, blank line, body. Thin glue, no logic.
pub struct Gh;

impl Api for Gh {
    fn get(&self, path: &str) -> Result<Resp, String> {
        let out = retry_busy(|| {
            std::process::Command::new("gh")
                .args([
                    "api",
                    "-i",
                    "-H",
                    "Accept: application/vnd.github+json",
                    path,
                ])
                .output()
        })
        .map_err(|e| format!("cannot run gh: {e}"))?;
        parse_include(&String::from_utf8_lossy(&out.stdout))
            .map_err(|e| format!("gh api {path}: {e}"))
    }
}

/// Run `f` (a process spawn) again while it fails with "text file busy":
/// a just-written executable can be held open for writing for a moment by
/// another thread's forked child (seen with the tests' stand-in `gh`).
pub fn retry_busy<T>(mut f: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut tries = 0;
    loop {
        match f() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => return r,
        }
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
    let link = head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("link")
            .then(|| v.trim().to_string())
    });
    let body =
        serde_json::from_str(body).unwrap_or_else(|_| Value::String(body.trim().to_string()));
    Ok(Resp { status, body, link })
}

/// Recorded responses keyed by exact path (tests, and `collect` output files).
#[derive(Default)]
pub struct Recorded {
    pub map: BTreeMap<String, Resp>,
}

impl Recorded {
    pub fn with(mut self, path: &str, status: u16, body: Value) -> Recorded {
        self.map.insert(
            path.to_string(),
            Resp {
                status,
                body,
                link: None,
            },
        );
        self
    }

    /// A page that links to a next one.
    pub fn with_next(mut self, path: &str, body: Value, next: &str) -> Recorded {
        self.map.insert(
            path.to_string(),
            Resp {
                status: 200,
                body,
                link: Some(format!(
                    "<https://api.github.com/{next}>; rel=\"next\", <https://api.github.com/x>; rel=\"first\""
                )),
            },
        );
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
    fn busy_spawns_are_retried_and_other_errors_are_not() {
        use std::io::{Error, ErrorKind};
        let mut n = 0;
        let r = retry_busy(|| {
            n += 1;
            if n < 3 {
                Err(Error::from(ErrorKind::ExecutableFileBusy))
            } else {
                Ok(n)
            }
        });
        assert_eq!(r.unwrap(), 3);
        let mut m = 0;
        let r: std::io::Result<()> = retry_busy(|| {
            m += 1;
            // A second call means the error was retried: answer Ok so the
            // assertions below fail at once instead of retrying forever
            // (D-058: a hang is not a catch).
            if m > 1 {
                return Ok(());
            }
            Err(Error::from(ErrorKind::NotFound))
        });
        assert!(r.is_err() && m == 1);
        let mut k = 0;
        let r: std::io::Result<()> = retry_busy(|| {
            k += 1;
            // Past the 51st call the retries did not stop: answer Ok so the
            // assertions below fail at once.
            if k > 51 {
                return Ok(());
            }
            Err(Error::from(ErrorKind::ExecutableFileBusy))
        });
        assert!(r.is_err() && k == 51);
    }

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
    fn cursor_pages_follow_next_links_and_fail_closed() {
        let r = parse_include(
            "HTTP/2.0 200 OK\nLink: <https://api.github.com/a?after=X>; rel=\"next\"\n\n[]",
        )
        .unwrap();
        assert_eq!(
            r.link.as_deref(),
            Some("<https://api.github.com/a?after=X>; rel=\"next\"")
        );
        assert_eq!(parse_include("HTTP/2.0 200 OK\n\n[]").unwrap().link, None);
        assert_eq!(
            next_link(
                "<https://api.github.com/p?after=2>; rel=\"prev\", <https://api.github.com/p?after=3>; rel=\"next\""
            ),
            Some("p?after=3".into())
        );
        assert_eq!(next_link("<https://evil.example/p>; rel=\"next\""), None);
        assert_eq!(next_link("<https://api.github.com/p>; rel=\"last\""), None);
        assert_eq!(next_link("garbage"), None);
        let api = Recorded::default()
            .with_next(
                "a?ref=m&per_page=100",
                json!([{ "i": 1 }]),
                "a?ref=m&after=c1",
            )
            .with_next("a?ref=m&after=c1", json!([{ "i": 2 }]), "a?ref=m&after=c2")
            .with("a?ref=m&after=c2", 200, json!([{ "i": 3 }]))
            .with("b?per_page=100", 500, json!({}))
            .with("c?per_page=100", 200, json!({}));
        assert_eq!(get_all_cursor(&api, "a?ref=m").unwrap().len(), 3);
        assert!(get_all_cursor(&api, "b").unwrap_err().contains("HTTP 500"));
        assert!(
            get_all_cursor(&api, "c")
                .unwrap_err()
                .contains("expected a list")
        );
        let off = Recorded::default().with("d?per_page=100", 200, json!([]));
        let mut off = off;
        off.map.get_mut("d?per_page=100").unwrap().link =
            Some("<https://evil.example/d>; rel=\"next\"".into());
        assert!(
            get_all_cursor(&off, "d")
                .unwrap_err()
                .contains("unusable next link")
        );
        // GitHub's last page still carries a Link header, without a next
        // link (prev and first only): that is the end, not an error.
        let mut last = Recorded::default().with("f?per_page=100", 200, json!([{ "i": 9 }]));
        last.map.get_mut("f?per_page=100").unwrap().link = Some(
            "<https://api.github.com/f?before=c1>; rel=\"prev\", <https://api.github.com/f>; rel=\"first\""
                .into(),
        );
        assert_eq!(get_all_cursor(&last, "f").unwrap(), vec![json!({ "i": 9 })]);
        let mut lp = Recorded::default();
        lp = lp.with_next("e?per_page=100", json!([]), "e?per_page=100");
        assert!(
            get_all_cursor(&lp, "e")
                .unwrap_err()
                .contains("more than 200 pages")
        );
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

    /// `n` full pages of 100 runs and then `last` runs, each page saying
    /// `total` (GitHub's `total_count`).
    fn runs_pages(n: usize, last: usize, total: u64) -> Recorded {
        let page = |k: usize, len: usize| {
            let runs: Vec<Value> = (0..len).map(|i| json!({ "id": k * 100 + i })).collect();
            json!({ "total_count": total, "workflow_runs": runs })
        };
        let mut api = Recorded::default();
        for k in 0..n {
            api = api.with(&format!("r?per_page=100&page={}", k + 1), 200, page(k, 100));
        }
        api.with(
            &format!("r?per_page=100&page={}", n + 1),
            200,
            page(n, last),
        )
    }

    #[test]
    fn a_capped_or_cut_off_list_fails_closed() {
        // Exactly at GitHub's 1,000-result cap: everything was read.
        let got = get_all(&runs_pages(10, 0, 1000), "r", "workflow_runs").unwrap();
        assert_eq!(got.len(), 1000);
        assert_eq!(got[999], json!({ "id": 999 }));
        // Over the cap: GitHub stops at 1,000 with a short (empty) page.
        assert_eq!(
            get_all(&runs_pages(10, 0, 1001), "r", "workflow_runs").unwrap_err(),
            "GET r: GitHub reports 1001 results but its pages gave 1000 (a capped or cut-off list)"
        );
        // A short page in the middle of a longer list.
        assert_eq!(
            get_all(&runs_pages(1, 50, 250), "r", "workflow_runs").unwrap_err(),
            "GET r: GitHub reports 250 results but its pages gave 150 (a capped or cut-off list)"
        );
        // The count went down while paging (a run was deleted): fine.
        assert_eq!(
            get_all(&runs_pages(1, 50, 149), "r", "workflow_runs")
                .unwrap()
                .len(),
            150
        );
        assert_eq!(
            get_all(&runs_pages(1, 50, 150), "r", "workflow_runs")
                .unwrap()
                .len(),
            150
        );
        // The highest count any page reported decides, not the last one.
        let mut api = runs_pages(1, 50, 150);
        api.map.get_mut("r?per_page=100&page=1").unwrap().body["total_count"] = json!(400);
        assert!(get_all(&api, "r", "workflow_runs").is_err());
    }
}
