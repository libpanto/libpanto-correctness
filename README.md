# libpanto-correctness

External correctness, invariant, and differential testing suite for [libpanto](https://github.com/libpanto/libpanto).

Tests `libpanto` strictly through its public C99 ABI (`panto.h` + `libpanto.a`) against:
- **Hard invariants** (on every file):
  - **Zero memory leaks**: every parse/validate/write/destroy cycle runs through a C counting `panto_allocator_t` and asserts `allocs == frees`.
  - **Lossless serialization**: `panto_doc_write_to_bytes()` on an untouched document must match the input byte-for-byte.
  - **Validator / Serializer parity**: if `panto_doc_validate()` returns `PANTO_OK`, canonical serialization must also return `PANTO_OK`.
  - **Canonicalize equivalence**: re-parsing the canonicalized output must produce the same entity tree and identical decoded leaf SHA-256 hashes.
- **Differential oracles**:
  - **Go** (`-go`): in-process Go stdlib (`net/mail`, `mime`, `mime/multipart`, `mime/quotedprintable`, `encoding/base64`).
  - **Python** (`-python`): persistent `python3 oracles/python_email.py --batch` worker using `email.policy.default`.
- **Corpora**: starter fixtures in `regressions/`, CPython `test_email` fixtures, and Apache SpamAssassin's public ham/spam corpus.

## Layout

```text
libpanto-correctness/
  go.mod
  panto/            # Thin cgo wrapper around panto.h + libpanto.a (with counting allocator)
  cmd/diffcheck/    # Invariant runner, Go oracle, diff classifier, and Markdown report writer
  oracles/          # Python email reference oracle (single-file & --batch JSON-lines mode)
  scripts/          # Build and corpus download helpers
  regressions/      # Small curated .eml regression fixtures
  corpora/          # Gitignored downloaded corpora
  bin/              # Gitignored compiled diffcheck binary
```

## Building

By default `scripts/build.sh` expects the `libpanto` repo at `../libpanto` (override with `LIBPANTO_DIR`):

```sh
# Rebuild libpanto (zig build) and bin/diffcheck
./scripts/build.sh

# Rebuild only bin/diffcheck (skip zig build)
./scripts/build.sh --no-zig

# Custom libpanto path
LIBPANTO_DIR=/path/to/libpanto ./scripts/build.sh
```

## Fetching Corpora

```sh
./scripts/fetch_cpython_corpus.sh        # ~48 curated RFC edge-case messages
./scripts/fetch_spamassassin_corpus.sh   # ~3,250 real ham + hostile spam emails
```

## Running `diffcheck`

```sh
# Starter regression fixtures (verbose)
./bin/diffcheck -v -recursive -go -python ./regressions

# Full 3-way triangulation + Markdown report across all corpora
./bin/diffcheck -recursive -strip-mbox-from -go -python -report report.md \
  ./regressions ./corpora/cpython-email/msg_*.txt ./corpora/spamassassin

# Strict RFC mode check
./bin/diffcheck -strict -v ./regressions
```

### Flags

| Flag | Description |
|---|---|
| `-go` | Compare entity tree and decoded leaf SHA-256s against Go stdlib (in-process). |
| `-python` | Compare entity tree and decoded leaf SHA-256s against `oracles/python_email.py` (persistent batch worker). |
| `-recursive` | Enable `PANTO_PARSE_FLAG_RECURSIVE_MESSAGE` (`message/rfc822` and `message/global`). |
| `-strip-mbox-from` | Strip a leading Unix mbox `From ` envelope line once after reading each file, before passing bytes to `libpanto`, Go, and Python. |
| `-strict` | Parse in `PANTO_PARSE_STRICT` mode instead of `PANTO_PARSE_LENIENT`. |
| `-report <path>` | Write a grouped Markdown report (scorecard, triage queue, and known differences table). |
| `-fail-on-diff` | Exit non-zero if any `BOTHDIFF` or unclassified single-oracle diff is found (in addition to hard invariant failures and leaks). |
| `-v` | Print per-file `OK`, `PARSE`, `GODIFF`, `GOERR`, `PYDIFF`, and `PYERR` lines. |

## Interpreting Raw CLI Output

### Summary line

```text
Summary: files=3299 parse_errors=0 invariant_fails=0 leaks=0 both_diffs=0 unclassified=3 go_diffs=4 (go_errs=38) py_diffs=64 elapsed=1.12s
```

- **`invariant_fails` & `leaks` (must be `0`)**: Any non-zero value is a **bug in `libpanto`** (lossless mismatch, validator/serializer disagreement, canonical re-parse mismatch, or memory leak).
- **`both_diffs` (high priority)**: Files where **both Go and Python parsed cleanly and both disagree with `libpanto`**. Treat these as likely `libpanto` bugs until proven otherwise.
- **`unclassified`**: Single-oracle diffs that do not match any documented rule in `cmd/diffcheck/report.go`. Inspect these to decide whether they are a bug or a known oracle quirk.
- **`go_diffs` / `py_diffs`**: Total raw disagreements with each oracle (includes already-known policy/oracle differences).
- **`go_errs`**: Files where Go's stricter `net/mail` or `mime/multipart` returned a parse error while `libpanto` recovered in lenient mode.
- **`parse_errors`**: Files where `panto_parse_bytes()` returned a non-OK status (expected on invalid messages in `-strict` mode; normally `0` in lenient mode).

### Per-file prefixes (with `-v` or on failure)

| Prefix | Meaning |
|---|---|
| `FAIL` | A hard invariant or allocator leak failed on this file. Always printed. |
| `OK` | All hard invariants and leak checks passed (only printed with `-v`). |
| `PARSE` | `libpanto` rejected the file (only printed with `-v`). |
| `GODIFF` / `PYDIFF` | Tree kind, child count, or decoded leaf SHA-256 differed from Go / Python (only printed with `-v`). |
| `GOERR` / `PYERR` | The Go or Python oracle itself failed to parse the file (only printed with `-v`). |

## Interpreting the Markdown Report (`-report report.md`)

The generated Markdown report is organized into three sections:

1. **Scorecard**: Top-level `PASS` / `NEEDS TRIAGE` status, runtime, and counts for every invariant and oracle check.
2. **Needs Triage**: Everything that actually requires human attention:
   - **Hard Invariant Failures**
   - **High-Priority `BOTHDIFF`** (Go & Python agree against `libpanto`)
   - **Unclassified Single-Oracle Diffs**
3. **Known Oracle / Policy Differences**: Single-oracle diffs that matched an explicit, RFC-verified rule in `classifyGoDiff()` / `classifyPyDiff()` (`cmd/diffcheck/report.go`), grouped by category with counts and sample file paths.

### Triage Workflow

When running against a new corpus or after changing `libpanto`:

1. Check **Needs Triage** in `report.md`.
2. For each listed file, inspect why it differed:
   - **Real bug in `libpanto`**: fix it in `libpanto`, add a minimal regression fixture in `regressions/` (and/or a Zig unit test in `libpanto`), and re-run until it disappears.
   - **Oracle quirk or intentional policy choice**: add an explicit rule with an RFC explanation in `classifyGoDiff()` or `classifyPyDiff()` inside `cmd/diffcheck/report.go` so future runs fold it into **Known Oracle / Policy Differences**.

Keeping **Needs Triage** at `0` on your baseline corpora ensures any future regression or genuinely new edge case stands out immediately.
