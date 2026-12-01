# GRID software

Code and tests for GRID. This repository holds no personal data: no names, addresses, VINs,
phone numbers, emails, coordinates, hosts or account IDs. A privacy gate enforces that on every push
and pull request, and all fixtures are synthetic.

## The gate (`crates/privacy-gate`)

`privacy-gate` is a small Rust tool with no network access. It exits nonzero on any finding and
never prints a matched value, only `file:line`, a rule id and `[REDACTED]` (`--json` gives the same
for machines).

- `privacy-gate scan --tree` or `scan --diff <base>..<head>`: checks text files for VINs that pass the
  ISO 3779 check digit, Luhn-valid card numbers, coordinate pairs with 4+ decimals, phone numbers,
  emails and public IPv4 addresses (reserved, documentation and private ranges are fine).
- Binary images are rejected unless listed in `privacy/images.txt`, and listed images are rejected if
  they carry EXIF/XMP GPS or a MakerNote.
- `privacy-gate meta --commits <range>` checks commit author and committer against
  `privacy/identities.txt` and scans commit messages; `meta --text -` checks text from stdin, for
  example a PR title and body.
- `privacy/canaries.txt` lists fake canary identifiers in the open; a hit anywhere fails and names
  its channel.
- `privacy/allow.toml` holds exact path + rule exceptions, each with a reason; entries that match
  nothing fail the gate.

CI (`.github/workflows/privacy.yml`) builds, tests, runs clippy, runs the gate and a pinned,
checksum-verified gitleaks.

## Local hook

```sh
cargo build --release -p privacy-gate
install -m 755 tools/hooks/pre-push .git/hooks/pre-push
mkdir -p ~/.config/grid && touch ~/.config/grid/private-identifiers.txt  # add your own identifiers, one per line
```

The identifier list stays on your machine and is never committed.
