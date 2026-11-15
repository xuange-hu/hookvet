# Changelog

## 0.1.0 (2026-11-16)

First release.

- Four hook surfaces, one model: hook scripts (`.git/hooks`, `.githooks`,
  `.husky`) scanned line by line with exact byte offsets, pre-commit config
  (repo/rev/hook records grouped per repo), lefthook config (`run:`/`script:`
  per command) and `.git/config` (ini sections — `core.hooksPath`,
  `url.*.insteadOf`, `core.fsmonitor` are hook attacks without a hook file).
- 22 rules in three passes: `lines` (12 rules: pipe-to-shell,
  download-then-run, encoded/eval'd payloads, credential paths, persistence,
  git-config tampering, `--no-verify`, destructive commands, track hiding,
  exfiltration, unpinned installs, missing shebang), `config` (7 rules: local
  pre-commit entries, unpinned `rev:`, plaintext hook repos, lefthook dangers,
  hooksPath escapes, insteadOf redirects, custom fsmonitor) and `relations`
  (3 rules: active hook with no versioned copy, divergent copies, hooksPath
  that points at nothing).
- Comments never fire; findings always carry file, line, byte offset and the
  exact text that triggered them.
- `hookvet scan` / `text` / `demo` / `rules` / `explain`, text + JSON + SARIF
  output, exit-code contract (0 clean / 1 findings / 2 unreadable).
- 6 MCP tools (`hookvet-mcp`, `mcp>=1.2,<2` extra): scan, text, rules, explain,
  sarif, demo.
- Built-in demo corpus — one miniature repository — that fires all 22 rules; a
  contract test keeps it that way.
