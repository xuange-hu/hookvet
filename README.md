# hookvet

[![CI](https://github.com/xuange-hu/hookvet/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/hookvet/actions/workflows/ci.yml)
![tests-103%20passing](https://img.shields.io/badge/tests-103%20passing-brightgreen)
![dependencies-0](https://img.shields.io/badge/dependencies-0-blue)
![rules-22](https://img.shields.io/badge/rules-22-informational)
![mcp-6%20tools](https://img.shields.io/badge/mcp-6%20tools-blueviolet)
![license-MIT](https://img.shields.io/badge/license-MIT-lightgrey)

Zero-dependency git hooks security auditor. Three passes — one reads hook scripts line by
line, one reads hook frameworks and git config, one reads **the gaps between files** — and
every conclusion carries the file, line and byte offset that produced it. [中文说明](README_CN.md)

```bash
uvx --from git+https://github.com/xuange-hu/hookvet hookvet demo
> **Not on PyPI yet.** The commands below install the `v1` tag straight from
> git; the name on PyPI is reserved but nothing is published there. `pip
> install hookvet` would 404 today.

```

## Why this exists

Git hooks are the highest-trust code in a repository: they run on **every commit**, with the
developer's own credentials, before any review. Secret scanners (gitleaks, trufflehog) look
for leaked *values*; nobody looks at the *hook code itself* — the `curl | sh` in
`.git/hooks/pre-commit`, the `rev: main` that moves under your feet, the `core.hooksPath`
that silently swaps every hook for code from elsewhere. hookvet reads hooks the way an
attacker wrote them:

1. **Three passes.** `lines` reads one script line at a time; `config` reads pre-commit /
   lefthook / husky configs and `.git/config`; `relations` reads the gaps between files
   (an active hook with no reviewed copy, a divergent copy, a hooksPath that points nowhere).
2. **Evidence-first.** Every finding names the file, the line, the byte offset and the exact
   text that triggered it. A conclusion you cannot re-check is a conclusion you must re-verify.
3. **Zero dependencies.** The audit runs where hooks run: every developer machine, every CI
   job, air-gapped runners. `pip install hookvet` pulls in nothing.
4. **Comments never fire.** A commented-out `curl | sh` is a review note, not a payload.
   Every rule skips comments; a rule that cries wolf on dead text gets muted.

## Three steps

```
# 1. run it without installing anything -- built-in corpus fires all 22 rules
uvx --from git+https://github.com/xuange-hu/hookvet hookvet demo

# 2. audit a repository (scripts + configs + .git/config, in one run)
uvx --from git+https://github.com/xuange-hu/hookvet hookvet scan .
uvx --from git+https://github.com/xuange-hu/hookvet hookvet scan . --explain

# 3. put it in CI (SARIF uploads straight to GitHub code scanning)
uvx --from git+https://github.com/xuange-hu/hookvet hookvet scan . \
    --sarif --fail-on high > hookvet.sarif
```

Python 3.10+. Zero runtime dependencies. The `mcp` extra is the only optional one.

## The three passes

| pass | what it reads | examples |
|------|---------------|----------|
| `lines` | one hook-script line at a time | `curl \| sh`, download-then-run, `base64 -d \| sh`, `eval $(...)`, credential paths (`~/.ssh`, `.git-credentials`, `.env`), persistence (crontab, rc files), `git config` tampering, `--no-verify`, `rm -rf`/`filter-branch`, history clearing, `curl -d "$(cat ...)"` exfiltration, unpinned `pip/npm install`, missing shebang |
| `config` | hook frameworks and `.git/config` | `repo: local` entry running a dangerous pattern, unpinned `rev:` (or none), `http://` hook repos, lefthook `run:` dangers, `core.hooksPath` escaping the repo, `url.*.insteadOf` redirects, custom `core.fsmonitor` |
| `relations` | the gaps between files | active hook in `.git/hooks` with **no** versioned copy, active hook that differs from the versioned copy, `core.hooksPath` that points at nothing |

22 rules (3 critical, 12 high, 6 medium, 1 note). The full table, with the reasoning and the
fix for each: [`docs/rules.md`](docs/rules.md). One rule at a time:

```bash
hookvet explain HKV030
```

## MCP

Six MCP tools over the same engine the CLI runs — what an agent sees and what a human runs
cannot drift apart:

```bash
uvx --from "git+https://github.com/xuange-hu/hookvet#egg=hookvet[mcp]" hookvet-mcp
```

`hookvet_scan`, `hookvet_text`, `hookvet_rules`, `hookvet_explain`, `hookvet_sarif`,
`hookvet_demo`. Claude Code / Cursor / Cline can audit hooks in a conversation, on a diff,
or over a repository, with the same evidence a terminal shows.

## How it compares

| | hookvet | gitleaks / trufflehog | pre-commit (framework) | shellcheck |
|---|---|---|---|---|
| what it judges | hook code and hook configs | file contents for secrets | runs your hooks | shell script quality |
| cross-file second pass | 3 relation rules | — | — | — |
| `.git/config` attacks (hooksPath, insteadOf, fsmonitor) | 4 rules | — | — | — |
| evidence (file + line + byte offset + text) | every finding | line | n/a | line |
| install | stdlib only | Go binary | Python tree | binary |

Secret scanners answer "did a credential leak"; hookvet answers "is this hook a payload".
They are complementary: a clean gitleaks run says nothing about the `rev: main` that a
maintainer never pinned.

## Verified, not asserted

- 99 tests, including a trigger **and** a clean sample per rule, byte-offset assertions, and
  a demo-corpus contract: every rule in the table must fire (`tests/test_demo.py`).
- `hookvet demo` runs the corpus end to end: 22/22 rules, 6 files, 27 findings.
- Exit-code contract is tested in both directions (`clean=0, bad=1`) and again in CI with
  real files, because that is what a CI gate runs.
- The zero-dependency claim is a test, not a sentence: CI asserts the core imports with no
  third-party modules loaded.

## Limitations

- Hook scripts are read as text, not executed or fully parsed: a payload split across
  variables or generated at runtime is out of reach (deliberately — the audit never runs
  hook code).
- pre-commit's YAML is field-parsed, not a full YAML document model; exotic nesting may be
  missed. lefthook: `run`/`script` fields only.
- `repo: local` entries are judged by the same pattern detectors as script lines; a
  dangerous command built from safe-looking fragments will not fire.
- Husky hooks are scanned as scripts (`.husky/`); husky's own config is not modelled.
- `.sample` hooks are skipped on purpose — git ships them inert.

## License

MIT.
