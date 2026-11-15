# 传播文案（待本人确认后发布；自动化不代发）

## Show HN 标题（英文，1 个候选）

**Show HN: hookvet – audit git hooks the way an attacker reads them (zero-dep, 22 rules)**

## Show HN 正文

Git hooks are the highest-trust code in a repository: they run on every commit, with the
developer's own credentials, before any review. Secret scanners look for leaked *values* —
nobody looks at the *hook code itself*.

hookvet is a zero-dependency Python auditor for that surface. Three passes:

1. `lines` — one hook script line at a time: `curl | sh`, download-then-run,
   `base64 -d | sh`, credential paths, persistence, `git config` tampering, exfiltration.
2. `config` — pre-commit / lefthook / husky configs and `.git/config`: `repo: local` entries
   with dangerous commands, unpinned `rev:`, `core.hooksPath` escapes, `url.*.insteadOf`
   redirects, custom `core.fsmonitor`.
3. `relations` — the gaps between files: an active hook in `.git/hooks` that has **no**
   versioned copy (runs on every commit, appears in no diff), a copy that diverged from the
   reviewed one, a hooksPath that silently disables every hook.

Every finding carries file + line + byte offset + the exact text that triggered it. There is
a built-in demo corpus that fires all 22 rules (`hookvet demo`), a contract test enforcing it,
and 6 MCP tools over the same engine.

`uvx --from git+https://github.com/xuange-hu/hookvet hookvet demo`

I'd love feedback on the relations pass specifically — the "active hook with no reviewed
copy" gap felt like the one real hiding place that no linter I tried covered.

## Reddit r/netsec（英文，1 个候选）

**Title:** hookvet: auditing git hook supply-chain attacks (pipe-to-shell, hooksPath escapes, unreviewed .git/hooks)

**Body:** Short write-up + link. Key points: hooks run pre-review with developer creds;
three attack classes (payload lines, config redirection, unreviewed active hooks);
evidence-style findings (byte offsets); zero deps; MIT.

## Reddit r/programming（不发——偏工程新闻，本项目更适合 r/netsec）

## X/Twitter（中文线程，3 条）

1. git hook 是仓库里信任等级最高的代码：每次提交都跑、带着你自己的凭据、先于任何 review。
   但密钥扫描器找的是泄露的值，没人看 hook 代码本身。我写了 hookvet 来补这个面。
2. 三遍扫描：逐行读 hook 脚本（curl|sh / base64|sh / 凭据路径 / 持久化 / 外传）、
   读 hook 框架配置与 .git/config（rev 不固定 / hooksPath 逃逸 / insteadOf 重定向）、
   读文件之间的缝隙（.git/hooks 里跑着一个没有任何 review 过的副本）。
3. 零依赖、证据式输出（文件+行号+字节偏移+原文）、内置语料一键验证 22 条规则、
   附 MCP 工具给 agent 用。MIT 开源：github.com/xuange-hu/hookvet

## 发布渠道说明

- HN / Reddit / X 本机当前网络不可达（2026-11-11 实测）；文案留存于此，等有可用网络时由本人确认发布。
- awesome PR（awesome-security、awesome-devsecops 相关列表）等 v0.1.0 稳定后再说。
