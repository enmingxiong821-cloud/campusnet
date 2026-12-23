# 防护能力审计工装（通用）

一份 **技术类别模板** + 一份 **目标档案** → 执行校验 → 落证据 → 出底稿。
引擎里没有任何产品专属逻辑：产品名、任务名、库路径、账号 ID 全是 `{{VAR}}` 占位符，
换一个被测产品 / 换一台机器，只换 `--target` 指向的档案，不改引擎、不改模板。

## 文件

| 文件 | 作用 |
|---|---|
| `audit_verify.py` | 引擎：模板校验 → 占位符替换 → 平台过滤 → 执行 → 证据 → 底稿 |
| `checks.spec.json` | 技术类别模板：机理 / 影响面 / 验证命令 / 通过判据 / 失败判据 |
| `target.json` | 当前被测目标的取值：engagement、vars、workdir、out_dir |
| `probes/` | 检查项用到的只读探针脚本（`srun_params.py` 静态读参数，`cooldown_probe.py` 临时库离线驱动冷却状态机） |
| `examples/` | 与产品无关的最小示例（模板 + 目标档案），可直接跑通 |
| `evidence.json` | 实测证据：每条检查的状态、命令、退出码、耗时、输出尾部 |
| `workpaper.md` | 渲染出的审计工作底稿（含实测汇总表） |

## 三条命令

```bash
python audit/audit_verify.py --dry-run              # 只渲染底稿，不执行任何命令
python audit/audit_verify.py --run --skip C2-01     # 执行适用检查并写 evidence.json
python audit/audit_verify.py --list                 # 列出检查项与本机适用性
```

`--run` 会合并已有的 `evidence.json`（只覆盖本次真正执行的项，保留 `run_at` 时间戳）；
要整份重来加 `--fresh`。`--only C1,C2` 只跑前缀匹配项，`--timeout` 调单条命令超时。

## 换一个被测产品 / 换一台机器

```bash
mkdir -p audit/targets
cp audit/target.json audit/targets/<产品>.json    # 改 engagement 和 vars
python audit/audit_verify.py --target audit/targets/<产品>.json --dry-run
```

`target.json` 的字段：

| 字段 | 含义 |
|---|---|
| `name` | 目标档案名，写进底稿页眉和 `evidence.json` 的 `_meta` |
| `engagement` | 合同号 / NDA / 被测产品 / 版本 / 基线日期，原样写进底稿 |
| `vars` | 占位符取值表：`TASK_NAME`、`RUN_PY`、`DB_PATH`、`ACCOUNT_ID` … |
| `workdir` | 检查命令的工作目录，相对目标档案所在目录（默认 `.`） |
| `out_dir` | 底稿与证据输出目录，相对目标档案所在目录（默认 `.`） |

内置占位符（不用写进档案）：`{{PYTHON}}`（当前解释器）、`{{AUDIT_DIR}}`、`{{REPO_ROOT}}`、`{{PLATFORM}}`。
命令行临时覆盖：`--var TASK_NAME=myservice --var DB_PATH=...`。
模板里留下的、没人填的占位符（如 `{{CONTRACT_ID}}`）原样保留，并在结尾 `[占位符]` 一行列出。

## 平台过滤

检查项可以声明 `"platforms": ["windows"]`（可选 `windows` / `win32` / `linux` / `darwin` / `macos` / `posix` / `any`）。
本机不匹配的检查记为 `SKIPPED`，**不计入未通过**，底稿里写明「平台不匹配」。
不写 `platforms` 则处处适用。

## 写一条检查项

```json
{
  "id": "C9-01",
  "name": "检查项名",
  "mechanism": "技术机理（为什么这样验证）",
  "impact": "影响面（不成立时意味着什么）",
  "command": ["{{PYTHON}}", "-c", "print('ok')"],
  "platforms": ["windows"],
  "pass_on": "(?i)ok",
  "fail_on": "(?i)Traceback|error",
  "pass_criteria": "通过判据（人话）",
  "fail_criteria": "失败判据（人话）"
}
```

判定按顺序：`pass_on` 命中 → PASS；否则 `fail_on` 命中 → FAIL；都没命中 → INCONCLUSIVE；
命令起不来 / 超时 → ERROR。`pass_on` 与 `fail_on` 都是 Python 正则，`re.S` 跨行匹配。

可选字段 `remediation`（人或命令怎么把这项修好）：写了就在底稿里渲染成「补救：」一行，
支持 `{{VAR}}` 占位符；不写不出现。FAIL 项的底稿因此自带修复入口。

## 退出码

| 退出码 | 含义 |
|---|---|
| 0 | 全部 PASS（或 `--dry-run` / `--list`） |
| 1 | 有 FAIL / INCONCLUSIVE / ERROR |
| 2 | 配置错误（参数、模板校验失败） |

## 自测

```bash
python -m pytest audit -q
```
