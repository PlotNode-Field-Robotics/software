#!/usr/bin/env python3
"""E-G1 analysis: answer the E-G1 questions from exp-g1-listener records.

Usage:
    python3 -I experiments/e-g1/analyze.py <records dir> [--cases cases.txt]

<records dir> holds the listener artifacts downloaded with `gh run download`
(any depth; every *.json with "schema": "e-g1/1" is read). The optional cases
file maps a GAMES run id to a case label, one "<run id> <label>" per line
(`#` starts a comment). Output is Markdown on stdout. Standard library only;
it reads files and prints, nothing else.
"""

import argparse
import json
import pathlib
import sys
from collections import defaultdict
from datetime import datetime

SCHEMA = "e-g1/1"
ACTIONS = ("requested", "in_progress", "completed")


def load(root):
    recs = []
    for p in sorted(pathlib.Path(root).rglob("*.json")):
        try:
            d = json.loads(p.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(d, dict) and d.get("schema") == SCHEMA:
            recs.append(d)
    return recs


def load_cases(path):
    cases = {}
    if not path:
        return cases
    for line in pathlib.Path(path).read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            rid, _, label = line.partition(" ")
            cases[rid] = label.strip()
    return cases


def ts(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def secs(a, b):
    a, b = ts(a), ts(b)
    return None if a is None or b is None else round((b - a).total_seconds(), 1)


def api(rec, part):
    v = rec.get("api", {}).get(part)
    return v if isinstance(v, dict) else {}


def fmt(v):
    return "-" if v is None else str(v)


def by_run(recs):
    runs = defaultdict(list)
    for r in recs:
        runs[str(r["event"]["id"])].append(r)
    for v in runs.values():
        v.sort(key=lambda r: (r["event"].get("run_attempt") or 0, r.get("received_at") or ""))
    return runs


def timeline(rs):
    out = ["| recv | action | att | ev status/concl | API attempt status/concl | jobs | artifacts |",
           "|---|---|---|---|---|---|---|"]
    for r in rs:
        e, a = r["event"], api(r, "attempt")
        jobs = api(r, "jobs").get("jobs") or []
        arts = api(r, "artifacts").get("artifacts") or []
        out.append("| {} | {} | {} | {}/{} | {}/{} | {} | {} |".format(
            fmt(r.get("received_at")), e.get("action"), e.get("run_attempt"),
            fmt(e.get("status")), fmt(e.get("conclusion")),
            fmt(a.get("status")) if "api_error" not in a else "API error",
            fmt(a.get("conclusion")),
            ", ".join("{}:{}/{}".format(j.get("name"), fmt(j.get("status")), fmt(j.get("conclusion")))
                      for j in jobs) or "-",
            ", ".join("{}#{}@{}".format(x.get("name"), x.get("id"), fmt(x.get("created_at")))
                      for x in arts) or "-"))
    return out


def answers(rs):
    """Per-run answers to the E-G1 questions (one line each)."""
    lines = []
    attempts = sorted({r["event"].get("run_attempt") for r in rs if r["event"].get("run_attempt")})
    for att in attempts:
        ar = [r for r in rs if r["event"].get("run_attempt") == att]
        count = {k: sum(1 for r in ar if r["event"].get("action") == k) for k in ACTIONS}
        others = sorted({r["event"].get("action") for r in ar} - set(ACTIONS))
        lines.append("- attempt {}: actions fired requested={} in_progress={} completed={}{}".format(
            att, count["requested"], count["in_progress"], count["completed"],
            " other={}".format(others) if others else ""))
        for r in ar:
            e, a = r["event"], api(r, "attempt")
            if e.get("action") == "in_progress":
                lines.append("  - in_progress: event status {}, API attempt {}/{} (run_started_at {})".format(
                    fmt(e.get("status")), fmt(a.get("status")), fmt(a.get("conclusion")),
                    fmt(a.get("run_started_at"))))
            if e.get("action") == "requested":
                lines.append("  - requested: event status {}/{}, API attempt {}/{}".format(
                    fmt(e.get("status")), fmt(e.get("conclusion")),
                    fmt(a.get("status")), fmt(a.get("conclusion"))))
            if e.get("action") == "completed":
                lines.append("  - completed: conclusion event {} / API attempt {}".format(
                    fmt(e.get("conclusion")), fmt(a.get("conclusion"))))
            # Payload fields and their agreement with the attempt endpoint.
            bad = [k for k in ("head_sha", "path", "event", "repository_id", "head_repository_id")
                   if a and "api_error" not in a and a.get(k) != e.get(k)]
            missing = [k for k in ("run_attempt", "head_repository_id") if e.get(k) is None]
            if bad or missing:
                lines.append("  - {} payload: missing {} / differs from API attempt in {}".format(
                    e.get("action"), missing or "none", bad or "none"))
            lat = secs(e.get("updated_at"), r.get("received_at"))
            if lat is not None:
                lines.append("  - {} hop (event updated_at -> listener start): {} s".format(
                    e.get("action"), lat))
    # Artifacts across attempts: newest view seen.
    last = rs[-1]
    arts = api(last, "artifacts").get("artifacts") or []
    started = api(last, "latest").get("run_started_at")
    for x in arts:
        wr = x.get("workflow_run") or {}
        lines.append("- artifact {} id {} created {} (latest run_started_at {}, created-started {} s), "
                     "expired {}, workflow_run.id {} head_sha {} head_repository_id {}".format(
                         x.get("name"), x.get("id"), fmt(x.get("created_at")), fmt(started),
                         fmt(secs(started, x.get("created_at"))), x.get("expired"),
                         wr.get("id"), fmt(wr.get("head_sha")), fmt(wr.get("head_repository_id"))))
    names = [x.get("name") for x in arts]
    dup = sorted({n for n in names if names.count(n) > 1})
    lines.append("- artifacts listed in the newest record: {} (duplicate names: {})".format(
        len(arts), dup or "none"))
    ids = defaultdict(set)
    for r in rs:
        for x in api(r, "artifacts").get("artifacts") or []:
            ids[x.get("name")].add(x.get("id"))
    changed = {n: sorted(v) for n, v in ids.items() if len(v) > 1}
    lines.append("- artifact ids that changed across records (same name): {}".format(changed or "none"))
    first = {r["event"].get("run_attempt"): r["event"].get("id") for r in rs}
    lines.append("- run id stays {} across attempts {}".format(
        sorted(set(first.values())), sorted(k for k in first if k)))
    return lines


def report(recs, cases):
    runs = by_run(recs)
    out = ["# E-G1 records: {} events, {} GAMES runs".format(len(recs), len(runs)), ""]
    for rid in sorted(runs, key=lambda k: int(k) if k.isdigit() else 0):
        rs = runs[rid]
        e = rs[0]["event"]
        out.append("## Run {} ({}) event={} branch={} sha={}".format(
            rid, cases.get(rid, "no case label"), e.get("event"), e.get("head_branch"),
            (e.get("head_sha") or "")[:12]))
        out.append("")
        out += timeline(rs)
        out.append("")
        out += answers(rs)
        out.append("")
    labelled = set(cases) - set(runs)
    if labelled:
        out.append("## Cases with NO record (no workflow_run event reached the listener)")
        out += ["- {} ({})".format(r, cases[r]) for r in sorted(labelled)]
    return "\n".join(out) + "\n"


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("records")
    ap.add_argument("--cases")
    a = ap.parse_args(argv)
    recs = load(a.records)
    if not recs:
        print("no e-g1 records under {}".format(a.records), file=sys.stderr)
        return 1
    sys.stdout.write(report(recs, load_cases(a.cases)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
