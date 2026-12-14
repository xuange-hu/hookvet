# hookvet — git hooks 安全审计器

[![CI](https://github.com/xuange-hu/hookvet/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/hookvet/actions/workflows/ci.yml)
![tests-103%20passing](https://img.shields.io/badge/tests-103%20passing-brightgreen)
![dependencies-0](https://img.shields.io/badge/dependencies-0-blue)
![rules-22](https://img.shields.io/badge/rules-22-informational)
![mcp-6%20tools](https://img.shields.io/badge/mcp-6%20tools-blueviolet)
![license-MIT](https://img.shields.io/badge/license-MIT-lightgrey)

零依赖 git hooks 安全审计器。三遍扫描——一遍逐行读 hook 脚本，一遍读 hook 框架配置与
`.git/config`，一遍读**文件之间的缝隙**——每条结论都带文件、行号与字节偏移证据。
[English](README.md)

```bash
uvx --from git+https://github.com/xuange-hu/hookvet hookvet demo
> **PyPI 上还没有发布。** 下面的命令直接从 git 装 `v1` 标签；PyPI 名字已占位，
> 现在 `pip install hookvet` 会 404。

```

## 为什么做这个

git hook 是仓库里信任等级最高的代码：它在**每一次提交**时运行，带着开发者自己的凭据，
先于任何 code review。密钥扫描器（gitleaks、trufflehog）找的是泄露的*值*；而
*hook 代码本身*没人看——`.git/hooks/pre-commit` 里的 `curl | sh`、随分支漂移的
`rev: main`、悄悄把所有 hook 换成外部代码的 `core.hooksPath`。hookvet 像攻击者一样读 hook：

1. **三遍扫描。** `lines` 逐行读 hook 脚本；`config` 读 pre-commit / lefthook / husky
   配置与 `.git/config`；`relations` 读文件之间的缝隙（活跃 hook 没有被 review 过的
   版本化副本、副本内容分叉、hooksPath 指向不存在的目录）。
2. **证据式输出。** 每条结论都给出文件、行号、字节偏移和触发它的原文。不能复核的结论，
   只能重新验证。
3. **零依赖。** 审计跑在 hook 运行的地方：每台开发机、每个 CI、离线环境。
   `pip install hookvet` 不拉任何第三方包。
4. **注释永不触发。** 被注释掉的 `curl | sh` 是 review 记录，不是载荷。所有规则跳过注释；
   对死文本狼来了的规则只会被静音。

## 三步上手

```
# 1. 不装任何东西先跑起来——内置语料触发全部 22 条规则
uvx --from git+https://github.com/xuange-hu/hookvet hookvet demo

# 2. 审计一个仓库（脚本 + 配置 + .git/config，一次运行全部覆盖）
uvx --from git+https://github.com/xuange-hu/hookvet hookvet scan .
uvx --from git+https://github.com/xuange-hu/hookvet hookvet scan . --explain

# 3. 接入 CI（SARIF 直传 GitHub code scanning）
uvx --from git+https://github.com/xuange-hu/hookvet hookvet scan . \
    --sarif --fail-on high > hookvet.sarif
```

Python 3.10+。零运行时依赖，`mcp` 是唯一可选 extra。

## 三遍扫描

| 遍 | 读什么 | 例子 |
|----|--------|------|
| `lines` | hook 脚本逐行 | `curl \| sh`、下载后执行、`base64 -d \| sh`、`eval $(...)`、凭据路径（`~/.ssh`、`.git-credentials`、`.env`）、持久化（crontab、rc 文件）、`git config` 篡改、`--no-verify`、`rm -rf`/`filter-branch`、清 history、`curl -d "$(cat ...)"` 外传、未固定版本的 `pip/npm install`、缺 shebang |
| `config` | hook 框架与 `.git/config` | `repo: local` 的危险 entry、`rev:` 未固定（或缺失）、`http://` 明文 hook 仓库、lefthook `run:` 危险模式、`core.hooksPath` 逃出仓库、`url.*.insteadOf` 重定向、自定义 `core.fsmonitor` |
| `relations` | 文件之间的缝隙 | `.git/hooks` 里的活跃 hook **没有**版本化副本、活跃 hook 与版本化副本内容不一致、`core.hooksPath` 指向不存在的目录 |

22 条规则（3 critical、12 high、6 medium、1 note）。完整规则表（含原理与修复）：
[`docs/rules.md`](docs/rules.md)。单条解释：

```bash
hookvet explain HKV030
```

## MCP

六个 MCP 工具跑的是 CLI 同一个引擎——agent 看到的和人类运行的不会漂移：

```bash
uvx --from "git+https://github.com/xuange-hu/hookvet#egg=hookvet[mcp]" hookvet-mcp
```

`hookvet_scan`、`hookvet_text`、`hookvet_rules`、`hookvet_explain`、`hookvet_sarif`、
`hookvet_demo`。Claude Code / Cursor / Cline 可以在对话、diff 或整个仓库上审计 hook，
拿到的证据和终端一致。

## 对比

| | hookvet | gitleaks / trufflehog | pre-commit（框架） | shellcheck |
|---|---|---|---|---|
| 审计对象 | hook 代码与 hook 配置 | 文件内容里的密钥 | 执行你的 hook | shell 脚本质量 |
| 跨文件第二遍 | 3 条 relations 规则 | — | — | — |
| `.git/config` 攻击（hooksPath、insteadOf、fsmonitor） | 4 条规则 | — | — | — |
| 证据（文件+行号+字节偏移+原文） | 每条都有 | 行号 | 不适用 | 行号 |
| 安装 | 仅标准库 | Go 二进制 | Python 依赖树 | 二进制 |

密钥扫描回答"凭据有没有泄露"；hookvet 回答"这个 hook 是不是载荷"。两者互补：
gitleaks 全绿，说明不了 `rev: main` 从未被固定这件事。

## 实测验证，而非口头断言

- 99 个测试：每条规则都有触发样本**和**干净样本、字节偏移断言，以及语料契约——
  表里每条规则必须被 demo 触发（`tests/test_demo.py`）。
- `hookvet demo` 端到端跑语料：22/22 条规则、6 个文件、27 条结论。
- 退出码契约双向实测（`clean=0, bad=1`），并在 CI 里用真实文件再验一遍——CI 门禁跑的就是它。
- 零依赖是测试不是形容词：CI 断言核心包导入后没有任何第三方模块被加载。

## 已知边界

- hook 脚本按文本读取，不执行也不做完整语法解析：拆在变量里或运行时生成的载荷抓不到
  （刻意如此——审计永不执行 hook 代码）。
- pre-commit 的 YAML 是字段级解析，不是完整 YAML 文档模型；极端嵌套可能漏。lefthook 只看
  `run`/`script` 字段。
- `repo: local` 的 entry 与脚本行用同一套模式检测器判断；由"看似安全的片段"拼出来的危险命令
  不会触发。
- husky hook 按脚本扫描（`.husky/`）；husky 自身配置不建模。
- `.sample` hook 有意跳过——git 发行它们时是惰性的。

## 许可证

MIT。
