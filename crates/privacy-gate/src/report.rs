//! Output. Only locations, rule ids, channel tags and fixed detail text are ever printed.

use crate::Finding;
use serde_json::json;

fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn line(prefix: &str, f: &Finding) -> String {
    let loc = if f.line == 0 {
        clean(&f.path)
    } else {
        format!("{}:{}", clean(&f.path), f.line)
    };
    let mut s = format!("{prefix}{loc}: {} [REDACTED]", f.rule);
    if let Some(c) = &f.channel {
        s.push_str(&format!(" channel={}", clean(c)));
    }
    if let Some(d) = &f.detail {
        s.push_str(&format!(" ({})", clean(d)));
    }
    s.push('\n');
    s
}

/// Findings, then warnings (which never change the exit code).
pub fn human(findings: &[Finding], warnings: &[Finding]) -> String {
    let mut s = String::new();
    for f in findings {
        s.push_str(&line("", f));
    }
    for w in warnings {
        s.push_str(&line("warning: ", w));
    }
    if findings.is_empty() {
        s.push_str("privacy-gate: clean\n");
    } else {
        s.push_str(&format!("privacy-gate: {} finding(s)\n", findings.len()));
    }
    s
}

fn items(findings: &[Finding]) -> Vec<serde_json::Value> {
    findings
        .iter()
        .map(|f| {
            json!({
                "path": f.path,
                "line": f.line,
                "rule": f.rule,
                "channel": f.channel,
                "detail": f.detail,
                "value": "[REDACTED]",
            })
        })
        .collect()
}

pub fn json(findings: &[Finding], warnings: &[Finding]) -> String {
    let v = json!({
        "ok": findings.is_empty(),
        "count": findings.len(),
        "findings": items(findings),
        "warnings": items(warnings),
    });
    format!("{v}\n")
}
