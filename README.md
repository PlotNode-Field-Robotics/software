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
- It also flags well-known credential shapes (`secret-token`: GitHub, AWS access key id, Slack, `sk-` API
  keys and PEM private-key headers). This rule cannot be excepted in `privacy/allow.toml`.
- Disguises that are handled: invisible characters, full-width and other-script digits, lookalike
  Greek/Cyrillic letters (every rule), percent/entity/escape/base64/hex forms, middle-dot and hyphen
  separators in card numbers, a hyphen inside a VIN, a value broken over two adjacent lines (comment
  markers and quote/continuation marks are ignored), quoted pieces joined with `+`, `.`, `..` or `&`,
  and `[at]`/`(dot)`-style email words. For canaries and private identifiers only (never the pattern
  rules), the gate also tries reversed text, ROT13, octal escapes, separator-tolerant hex, base32,
  adjacent base64 literals joined after decoding, and base64 nested up to 5 deep; all of it bounded in
  depth, number of views and line length.
- Binary images are rejected unless listed in `privacy/images.txt`, and listed images are rejected if
  they carry EXIF/XMP GPS or a MakerNote.
- `privacy-gate meta --commits <range>` checks commit author and committer against
  `privacy/identities.txt` and scans commit messages; `meta --text -` checks text from stdin, for
  example a PR title and body.
- `privacy/canaries.txt` lists fake canary identifiers in the open; a hit anywhere fails and names
  its channel.
- `privacy/allow.toml` holds exact path + rule exceptions, each with a reason; entries that match
  nothing fail the gate.

### Known limits of the scanner

A line-pattern scanner cannot stop every disguise. Not handled, or handled only in the narrow case named, on purpose:

- an IPv4 address written as one decimal integer is flagged only right after an address word (`ip`,
  `addr`, `address`, `host`, `server`, `gateway`, `endpoint`) or `://`: far too many 8 to 10 digit
  numbers in code and data would match anywhere else. Hex and octal integers are not handled;
- a letter glued to the front of an address is flagged only for one letter that starts a token and a
  first part of 100 or more: four-part version strings (`v1.2.3.4`) have the same shape and a small first
  part, so an address with a first part below 100 behind a letter, and a longer prefix, are not flagged;
- quoted pieces with no operator between them (shell, C and Python adjacency): common in scripts;
- a VIN or card number split by spaces inside a VIN, over three or more lines, or with a line between the
  halves; ASCII dots between card groups (decimals and versions);
- a value split across two files, and ciphers other than ROT13 (Caesar shifts, leetspeak, shuffled
  characters);
- credential shapes other than the listed prefixes (no entropy-based detection).

CI (`.github/workflows/privacy.yml`) builds, tests, runs clippy, runs the gate and a pinned,
checksum-verified gitleaks.

## Local hook

```sh
cargo build --release -p privacy-gate
install -m 755 tools/hooks/pre-push .git/hooks/pre-push
mkdir -p ~/.config/grid && touch ~/.config/grid/private-identifiers.txt  # add your own identifiers, one per line
```

The identifier list stays on your machine and is never committed.
