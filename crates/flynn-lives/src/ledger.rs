//! The FLYNN LIVES ledger: an append-only, hash-chained record of every
//! DUMONT `ci-ok` verdict and every signed FLYNN card.
//!
//! One JSON object per line. Each record carries its position (`seq`), the
//! hash of the previous record (`prev`) and its own hash (`hash`, sha256 over
//! the canonical text of everything else). A line is accepted only if it is
//! byte-for-byte what [`render_line`] would write, so one record has exactly
//! one text. The file only ever grows: [`is_extension`].
//!
//! Where it lives: the orphan branch `flynn-ledger`, written fast-forward
//! only by the nightly workflow. A cards record keeps the full manifest and
//! signature text, so it survives a deleted or edited PR comment.

use flynn::util::sha256_tag;
use serde::{Deserialize, Serialize};

pub const ZERO: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Payload {
    /// One `ci-ok` check run posted by SAILER for a judged head.
    Verdict {
        /// 0 when the check run names no pull request.
        pr: u64,
        head: String,
        check_run_id: u64,
        /// The check run's conclusion (`success`, `failure`, ...).
        verdict: String,
        completed_at: String,
        /// `sha256:` of the check run's canonical fields (see `seal`).
        evidence: String,
        /// The checks a FLYNN waiver card passed for this verdict, from the
        /// summary's machine line (`flynn::checks::machine_line`). Absent
        /// (empty) on every verdict without a waiver, so older lines keep
        /// their exact text and hash.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        waived: Vec<String>,
        /// The comment id of that waiver card (absent: 0, none named).
        #[serde(default, skip_serializing_if = "is_zero")]
        card: u64,
    },
    /// A guard card whose signature verified when it was sealed.
    Card {
        pr: u64,
        comment_id: u64,
        head: String,
        approval: String,
        /// Fingerprint of the signing key.
        signer: String,
        /// The manifest text exactly as signed.
        manifest: String,
        /// The armored SSH signature.
        signature: String,
    },
    /// A FLYNN-signed settings baseline seen on main (W-6): its serial is the
    /// high-water mark, so an older signed baseline cannot be put back.
    Baseline {
        serial: u64,
        /// `sha256:` of the exact baseline bytes.
        digest: String,
        /// Fingerprint of the signing key.
        signer: String,
    },
}

impl Payload {
    /// Chronological order: a verdict by completion time then check run id,
    /// a card by comment id.
    pub fn order_key(&self) -> (&str, u64) {
        match self {
            Payload::Verdict {
                completed_at,
                check_run_id,
                ..
            } => (completed_at.as_str(), *check_run_id),
            Payload::Card { comment_id, .. } => ("", *comment_id),
            Payload::Baseline { serial, .. } => ("", *serial),
        }
    }

    /// What makes two payloads the same fact (so a night's re-seal adds nothing).
    pub fn key(&self) -> String {
        match self {
            Payload::Verdict { check_run_id, .. } => format!("verdict:{check_run_id}"),
            Payload::Card {
                comment_id,
                manifest,
                signature,
                ..
            } => format!(
                "card:{comment_id}:{}",
                sha256_tag(format!("{manifest}\n{signature}").as_bytes())
            ),
            Payload::Baseline { serial, digest, .. } => format!("baseline:{serial}:{digest}"),
        }
    }
}

/// The newest sealed settings baseline: (serial, digest).
pub fn baseline_mark(records: &[Record]) -> Option<(u64, &str)> {
    records
        .iter()
        .filter_map(|r| match &r.body.payload {
            Payload::Baseline { serial, digest, .. } => Some((*serial, digest.as_str())),
            _ => None,
        })
        .max_by_key(|(s, _)| *s)
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Unsealed {
    pub seq: u64,
    pub prev: String,
    #[serde(flatten)]
    pub payload: Payload,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Record {
    #[serde(flatten)]
    pub body: Unsealed,
    pub hash: String,
}

fn hash_of(u: &Unsealed) -> String {
    sha256_tag(
        serde_json::to_string(u)
            .expect("record serializes")
            .as_bytes(),
    )
}

pub fn seal(seq: u64, prev: &str, payload: Payload) -> Record {
    let body = Unsealed {
        seq,
        prev: prev.to_string(),
        payload,
    };
    let hash = hash_of(&body);
    Record { body, hash }
}

pub fn render_line(r: &Record) -> String {
    let mut s = serde_json::to_string(r).expect("record serializes");
    s.push('\n');
    s
}

pub fn render(records: &[Record]) -> String {
    records.iter().map(render_line).collect()
}

/// Parse and fully verify a ledger text (empty text = empty ledger).
pub fn parse(text: &str) -> Result<Vec<Record>, String> {
    if !text.is_empty() && !text.ends_with('\n') {
        return Err("ledger does not end with a line break".into());
    }
    let mut out: Vec<Record> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let r: Record = serde_json::from_str(line).map_err(|e| format!("ledger line {n}: {e}"))?;
        if render_line(&r).trim_end_matches('\n') != line {
            return Err(format!("ledger line {n}: not in canonical form"));
        }
        if r.body.seq != i as u64 {
            return Err(format!("ledger line {n}: seq is {}, want {i}", r.body.seq));
        }
        let want_prev = out.last().map_or(ZERO, |p| p.hash.as_str());
        if r.body.prev != want_prev {
            return Err(format!(
                "ledger line {n}: prev does not match the line before"
            ));
        }
        if r.hash != hash_of(&r.body) {
            return Err(format!("ledger line {n}: hash does not match the record"));
        }
        out.push(r);
    }
    Ok(out)
}

/// The hash a new record must name as `prev`.
pub fn head(records: &[Record]) -> &str {
    records.last().map_or(ZERO, |r| r.hash.as_str())
}

/// Append the payloads that are not in the ledger yet; returns how many.
pub fn append_new(records: &mut Vec<Record>, payloads: Vec<Payload>) -> usize {
    let mut known: std::collections::BTreeSet<String> =
        records.iter().map(|r| r.body.payload.key()).collect();
    let mut added = 0;
    for p in payloads {
        if !known.insert(p.key()) {
            continue;
        }
        let r = seal(records.len() as u64, head(records), p);
        records.push(r);
        added += 1;
    }
    added
}

/// N-3: every commit of the ledger branch, oldest first, as (commit, text).
/// Each text must parse, and each must extend the one before: the ledger's
/// head never goes back anywhere in its history, not only at the tip.
pub fn check_history(versions: &[(String, String)]) -> Result<u64, String> {
    let mut prev = String::new();
    for (c, text) in versions {
        parse(text).map_err(|e| format!("ledger at {c}: {e}"))?;
        if !is_extension(&prev, text) {
            return Err(format!(
                "ledger at {c} is not an extension of the commit before it (rolled back or rewritten)"
            ));
        }
        prev = text.clone();
    }
    Ok(parse(&prev)?.len() as u64)
}

/// The new text only adds whole lines after the old text.
pub fn is_extension(old: &str, new: &str) -> bool {
    new.starts_with(old) && (old.is_empty() || old.ends_with('\n'))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn verdict(id: u64, conclusion: &str) -> Payload {
        Payload::Verdict {
            pr: 7,
            head: "a".repeat(40),
            check_run_id: id,
            verdict: conclusion.into(),
            completed_at: "2026-01-02T03:04:05Z".into(),
            evidence: sha256_tag(b"x"),
            waived: vec![],
            card: 0,
        }
    }

    #[test]
    fn append_parse_round_trip_and_dedupe() {
        let mut v = Vec::new();
        assert_eq!(
            append_new(&mut v, vec![verdict(1, "success"), verdict(2, "failure")]),
            2
        );
        assert_eq!(
            append_new(&mut v, vec![verdict(2, "failure"), verdict(3, "success")]),
            1
        );
        let text = render(&v);
        assert_eq!(parse(&text).unwrap(), v);
        assert_eq!(v[0].body.prev, ZERO);
        assert_eq!(v[1].body.prev, v[0].hash);
        assert_eq!(head(&v), v[2].hash);
        assert_eq!(head(&[]), ZERO);
    }

    #[test]
    fn any_edit_breaks_the_chain() {
        let mut v = Vec::new();
        append_new(&mut v, vec![verdict(1, "success"), verdict(2, "success")]);
        let text = render(&v);
        // Flip a verdict.
        assert!(parse(&text.replacen("\"success\"", "\"failure\"", 1)).is_err());
        // Drop the first line.
        let tail: String = text.lines().skip(1).map(|l| format!("{l}\n")).collect();
        assert!(parse(&tail).is_err());
        // Reorder.
        let l: Vec<&str> = text.lines().collect();
        assert!(parse(&format!("{}\n{}\n", l[1], l[0])).is_err());
        // Missing final newline, extra field, blank line.
        assert!(parse(text.trim_end()).is_err());
        assert!(parse(&text.replacen("{", "{\"x\":1,", 1)).is_err());
        assert!(parse(&format!("\n{text}")).is_err());
        assert!(parse("").unwrap().is_empty());
    }

    #[test]
    fn rewritten_record_with_fixed_hash_still_fails_the_next_link() {
        let mut v = Vec::new();
        append_new(&mut v, vec![verdict(1, "failure"), verdict(2, "success")]);
        // An attacker rewrites line 1 and recomputes its own hash.
        let forged = seal(0, ZERO, verdict(1, "success"));
        let text = format!("{}{}", render_line(&forged), render_line(&v[1]));
        let err = parse(&text).unwrap_err();
        assert!(err.contains("line 2") && err.contains("prev"), "{err}");
    }

    #[test]
    fn the_whole_history_must_only_grow() {
        let mut v = Vec::new();
        append_new(&mut v, vec![verdict(1, "success")]);
        let one = render(&v);
        append_new(&mut v, vec![verdict(2, "success")]);
        let two = render(&v);
        let h = |t: &[&str]| -> Vec<(String, String)> {
            t.iter()
                .enumerate()
                .map(|(i, x)| (format!("c{i}"), x.to_string()))
                .collect()
        };
        assert_eq!(check_history(&h(&[&one, &two, &two])).unwrap(), 2);
        assert_eq!(check_history(&[]).unwrap(), 0);
        // An older attested ledger committed on top: the tip alone looks fine.
        let e = check_history(&h(&[&one, &two, &one])).unwrap_err();
        assert!(e.contains("c2") && e.contains("rolled back"), "{e}");
        let e = check_history(&h(&[&one, "garbage\n"])).unwrap_err();
        assert!(e.starts_with("ledger at c1"), "{e}");
    }

    #[test]
    fn extension_means_whole_lines_added() {
        assert!(is_extension("", "a\n"));
        assert!(is_extension("a\n", "a\nb\n"));
        assert!(is_extension("a\n", "a\n"));
        assert!(!is_extension("a\n", "b\n"));
        assert!(!is_extension("a", "ab\n"));
        assert!(!is_extension("a\nb\n", "a\n"));
    }

    #[test]
    fn baseline_records_round_trip_and_mark_the_highest_serial() {
        let b = |serial: u64, d: &str| Payload::Baseline {
            serial,
            digest: format!("sha256:{}", d.repeat(64)),
            signer: "SHA256:x".into(),
        };
        let mut v = Vec::new();
        assert_eq!(baseline_mark(&v), None);
        append_new(
            &mut v,
            vec![verdict(1, "success"), b(2, "a"), b(5, "b"), b(3, "c")],
        );
        assert_eq!(parse(&render(&v)).unwrap(), v);
        let (s, d) = baseline_mark(&v).unwrap();
        assert_eq!((s, d), (5, format!("sha256:{}", "b".repeat(64)).as_str()));
        assert_eq!(b(2, "a").order_key(), ("", 2));
        assert_ne!(b(2, "a").key(), b(2, "b").key());
        assert_eq!(append_new(&mut v, vec![b(5, "b")]), 0, "same fact");
    }

    #[test]
    fn card_key_depends_on_the_signed_text() {
        let c = |sig: &str| Payload::Card {
            pr: 1,
            comment_id: 9,
            head: "b".repeat(40),
            approval: "guard".into(),
            signer: "SHA256:x".into(),
            manifest: "m\n".into(),
            signature: sig.into(),
        };
        let first = c("s1").key();
        assert_ne!(first, c("s2").key());
        assert!(first.starts_with("card:9:sha256:"), "{first}");
        assert_eq!(c("s1").key(), first);
    }

    #[test]
    fn old_verdict_lines_keep_their_exact_text_and_hash() {
        // The shape every sealed verdict had before waivers (the courier
        // pins a hash of the ledger's lines, so they must never change).
        let unsealed = format!(
            "{{\"seq\":0,\"prev\":\"{ZERO}\",\"kind\":\"verdict\",\"pr\":2,\"head\":\"{}\",\"check_run_id\":142901312731,\"verdict\":\"success\",\"completed_at\":\"2026-12-01T18:51:48Z\",\"evidence\":\"{}\"}}",
            "1".repeat(40),
            sha256_tag(b"e")
        );
        let hash = sha256_tag(unsealed.as_bytes());
        let line = format!(
            "{},\"hash\":\"{hash}\"}}\n",
            &unsealed[..unsealed.len() - 1]
        );
        let recs = parse(&line).unwrap();
        assert_eq!(render(&recs), line);
        assert_eq!(recs[0].hash, hash);
        let Payload::Verdict { waived, card, .. } = &recs[0].body.payload else {
            panic!("a verdict")
        };
        assert!(waived.is_empty() && *card == 0);
        // A waived verdict: the two fields after evidence, then the hash.
        let w = seal(
            1,
            &hash,
            Payload::Verdict {
                pr: 3,
                head: "2".repeat(40),
                check_run_id: 9,
                verdict: "success".into(),
                completed_at: "2026-12-02T00:00:00Z".into(),
                evidence: sha256_tag(b"f"),
                waived: vec!["tests".into(), "zoo-diff".into()],
                card: 77,
            },
        );
        let l = render_line(&w);
        assert!(
            l.contains(&format!(
                "\"evidence\":\"{}\",\"waived\":[\"tests\",\"zoo-diff\"],\"card\":77,\"hash\":",
                sha256_tag(b"f")
            )),
            "{l}"
        );
        let both = format!("{line}{l}");
        assert_eq!(render(&parse(&both).unwrap()), both);
        // A card id alone is kept; an explicit empty field is not canonical.
        let c = seal(
            0,
            ZERO,
            Payload::Verdict {
                pr: 3,
                head: "2".repeat(40),
                check_run_id: 9,
                verdict: "success".into(),
                completed_at: "2026-12-02T00:00:00Z".into(),
                evidence: sha256_tag(b"f"),
                waived: vec![],
                card: 5,
            },
        );
        let cl = render_line(&c);
        assert!(cl.contains("\"card\":5,") && !cl.contains("waived"), "{cl}");
        let padded = line.replacen(",\"hash\"", ",\"waived\":[],\"card\":0,\"hash\"", 1);
        assert!(
            parse(&padded)
                .unwrap_err()
                .contains("not in canonical form")
        );
        assert!(is_zero(&0) && !is_zero(&1));
    }
}
