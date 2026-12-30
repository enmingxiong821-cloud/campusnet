# 防护能力审计工装（引擎通用 + campusnet 模板）

一份 **技术类别模板** + 一份 **目标档案** → 执行校验 → 落证据 → 出底稿。
引擎本身不含产品专属逻辑：产品名、任务名、库路径、账号 ID 等都走 `{{VAR}}` 占位符。
但仓库自带的 `checks.spec.json` 与 `probes/` 是 **campusnet 专用模板**（C3-01 直接查
`accounts` 表与 `_obf` 列，C2-02 源码级解析 `srun.py`（账号 extra_fields 与门户验证码
单列 C2-03 人工确认），C4-01 驱动 `campusnet` 的 Monitor 状态机）：同一产品换机器 / 换目标档案
只换 `--target`，换不同产品还需另写模板与探针（`examples/` 是与产品无关的最小模板）。

## 文件

| 文件 | 作用 |
|---|---|
| `audit_verify.py` | 引擎：模板校验 → 占位符替换 → 平台过滤 → 执行 → 证据 → 底稿 |
| `checks.spec.json` | 技术类别模板（当前为 campusnet 专用）：机理 / 影响面 / 验证命令 / 通过判据 / 失败判据 |
| `target.json` | 当前被测目标的取值：engagement、vars、workdir（模板用 `{{REPO_ROOT}}`，复制到 `audit/targets/` 后仍指向仓库根；可选 out_dir、redact） |
| `probes/` | 检查项用到的只读探针脚本（`srun_params.py` AST 静态读字面量与 `SrunConfig` 默认值；`cooldown_probe.py` 临时库离线驱动冷却状态机，会话复核换替身并禁 socket） |
| `examples/` | 与产品无关的最小示例（模板 + 目标档案），可直接跑通 |
| `evidence.json` | 实测证据（运行产物，**不入库**：默认写系统临时目录 `audit-verify`，`audit/.gitignore` 已忽略） |
| `workpaper.md` | 渲染出的审计工作底稿（运行产物，同上不入库） |

## 常用命令

```bash
python audit/audit_verify.py --dry-run              # 只渲染底稿，不执行任何命令
python audit/audit_verify.py --run                  # 只执行无副作用检查，写 evidence.json（默认输出到临时目录）
python audit/audit_verify.py --run --only C2-01     # 显式点名执行带 side_effects 的检查（会触网/读生产库）
python audit/audit_verify.py --list                 # 列出检查项与本机适用性
```

常用参数：`--spec <file>` 换一份技术类别模板（默认 `audit/checks.spec.json`）；`--target <file>`
换目标档案（默认 `audit/target.json` 或 `AUDIT_TARGET`）；`--out-dir <dir>` 指定底稿/证据输出目录；
`--skip <前缀,...>` 按检查项 ID 前缀跳过（命中的检查项在 `--run` 里显式记 `SKIPPED` 并写原因）；
`--only <前缀,...>` 只跑前缀匹配项（任一前缀匹配不到任何检查项、或 `--only`/`--skip` 合并后
没有任何可执行项时按配置错误退出 2，不写 evidence/底稿；`--skip` 单独排空全部检查项同样退出 2）；
`--timeout <秒>` 单条命令超时（必须为
大于 0 的有限数，`inf`/`nan`/非正数按配置错误退出 2）。`--only` 与 `--skip` 均逗号分隔、可写前缀
`C1` 或完整 ID `C1-01`；`--skip` 命中 manual 项时仍记「待人工确认」，不会降级成 SKIPPED。

**安全默认**（审查 P2-66 / 复核 8）：

- 模板里带 `side_effects` 的检查（如 C2-01 会向真实门户发登录、C3-01/C5-01 会读生产库）
  `--run` 默认记为 `SKIPPED`，`--only` 显式点名或加 `--allow-side-effects` 才执行；
- 默认输出目录是系统临时目录下的 `audit-verify`（不写仓库），要存档用 `--out-dir <仓库外目录>`；
- 写 `evidence.json` / `workpaper.md` 前对 SID、主机名、`Users`/`home` 路径脱敏（目标档案写
  `"redact": false` 关闭，`"redact": {"extra": [["regex", "repl"]]}` 追加规则）；执行失败时的
  `note`（含 POSIX `OSError` 文本里的可执行文件路径/用户名）同样过脱敏；
- `_meta` 记录 `generated_at` / `commit` / `version`（git describe）/ `platform` / `spec_sha256` /
  `target_sha256` / `workdir`（已脱敏，仅展示）/ `vars`（`--var` 覆盖，值已脱敏，仅展示）/
  `workdir_sha256` / `vars_sha256`（原始 workdir 与每个 `--var` 原值的 sha256，只存哈希不存明文，
  用于合并比较——不同用户/主机的路径脱敏后同形也不会被误判成同一指纹）。

`--run` 全量执行会**整份重生成** `evidence.json`（不混入旧 commit 的条目）；只有 `--only`
局部执行才合并已有 `evidence.json`（保留未执行项的 `run_at` 时间戳），合并前校验
`_meta.spec_sha256` / `_meta.target_sha256` / `platform` / `workdir_sha256` / `vars_sha256`
（原始 workdir 与 `--var` 原值的哈希指纹），模板、目标档案、平台、工作目录或 `--var` 任意一项
变了就自动丢弃旧证据，并且只保留当前模板仍存在的检查项 ID；旧 evidence 里形状不合法的条目
（非对象、缺字符串 `status`/`note`）也直接丢弃，后续 `--run`/`--dry-run` 不会 traceback；`--fresh` 强制清空。
`--only C1,C2` 只跑前缀匹配项，`--skip C4` 按前缀跳过（记 `SKIPPED`），`--timeout` 调单条命令
超时（须为大于 0 的有限数）。

## 换一台机器 / 换目标档案（同一产品）

```bash
mkdir -p audit/targets
cp audit/target.json audit/targets/<产品>.json    # 改 engagement 和 vars
python audit/audit_verify.py --target audit/targets/<产品>.json --dry-run
```

`target.json` 的 `workdir` 与 `vars` 里的路径都写成 `{{REPO_ROOT}}/...`（内置占位符，引擎展开成
仓库根绝对路径），所以档案复制到 `audit/targets/` 这层子目录后不用改路径也不会失效。若手写相对路径，
它相对的是**目标档案所在目录**（在 `audit/targets/` 下要写 `../..`）；`workdir` 解析后目录不存在
按配置错误退出 2，不会静默回退到调用者的当前目录。

同一产品的不同机器/账号只改 target 档案的 engagement 与 vars，引擎不用动；换不同产品时，
`checks.spec.json` 的命令与 `probes/` 都是 campusnet 专用，需要另写模板与探针
（可参考 `examples/minimal.spec.json`），引擎本身可复用。

`target.json` 的字段：

| 字段 | 含义 |
|---|---|
| `name` | 目标档案名，写进底稿页眉和 `evidence.json` 的 `_meta` |
| `engagement` | 合同号 / NDA / 被测产品 / 版本 / 基线日期，原样写进底稿 |
| `vars` | 占位符取值表：`TASK_NAME`、`RUN_PY`、`DB_PATH`、`ACCOUNT_ID` …；值里可用 `{{REPO_ROOT}}` 等内置占位符 |
| `workdir` | 检查命令的工作目录，支持 `{{REPO_ROOT}}` 等内置占位符；相对路径相对目标档案所在目录（默认 `.`）；目录不存在按配置错误退出 2 |
| `out_dir` | 底稿与证据输出目录，相对目标档案所在目录（可省略：默认系统临时目录 `audit-verify`，**不写仓库**） |
| `redact` | 可选：`false` 关闭脱敏；或 `{"extra": [["regex", "repl"]]}` 追加脱敏规则（默认开启 SID/主机名/用户路径脱敏） |

内置占位符（不用写进档案）：`{{PYTHON}}`（当前解释器）、`{{AUDIT_DIR}}`、`{{REPO_ROOT}}`、`{{PLATFORM}}`。
命令行临时覆盖：`--var TASK_NAME=myservice --var DB_PATH=...`。
模板里留下的、没人填的占位符（如 `{{CONTRACT_ID}}`）原样保留，并在结尾 `[占位符]` 一行列出；
扫描范围同时覆盖模板与合并后的 engagement（目标档案里的合同号 / NDA / 产品 / 版本 / 基线日期占位符都会列出）。

## 平台过滤

检查项可以声明 `"platforms": ["windows"]`（可选 `windows` / `win32` / `linux` / `darwin` / `macos` / `posix` / `any`）。
本机不匹配的检查记为 `SKIPPED`，**不计入未通过**，底稿里写明「平台不匹配」。
不写 `platforms` 则处处适用。`--skip` 前缀命中的检查项同样记 `SKIPPED` 并写入原因。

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

判定按顺序：`fail_on` 命中 → FAIL（优先于 `pass_on`，不论退出码）；退出码非 0 且未命中
`fail_on` → ERROR；退出码 0 且 `pass_on` 命中 → PASS；退出码 0 且都没命中 → INCONCLUSIVE；
命令起不来 / 超时 → ERROR。`pass_on` 与 `fail_on` 都是 Python 正则，`re.S` 跨行匹配，
且必须是非空字符串（空判据在模板校验阶段即按配置错误拒绝，退出码 2）。stdout 与 stderr 拼接
时，若 stdout 末尾没有换行会补一个换行再拼 stderr，按行锚定的判据不会因粘连漏判。

检查项可选字段 `side_effects`（字符串或数组，如 `["network"]`、`["production-db"]`）：
声明会触网/读写生产库的检查默认跳过，不参与自动审计。

检查项可选字段 `manual`（非空字符串，现场人工确认步骤）：声明 `manual` 的检查项不执行命令、
不要求也不能声明 `command` / `pass_on` / `fail_on`；`--run` 时记为 `MANUAL`（底稿显示「待人工确认」），
**不进入 PASS/结论汇总**，与自动项分开列出。用于软件无法验证的项（如 BIOS Restore AC Power Loss，
见 `checks.spec.json` 的 C1-03；账号 extra_fields/门户验证码见 C2-03）。

可选字段 `remediation`（人或命令怎么把这项修好）：写了就在底稿里渲染成「补救：」一行，
支持 `{{VAR}}` 占位符；不写不出现。FAIL 项的底稿因此自带修复入口。

## 退出码

| 退出码 | 含义 |
|---|---|
| 0 | 全部 PASS（或 `--dry-run` / `--list`） |
| 1 | 有 FAIL / INCONCLUSIVE / ERROR |
| 2 | 配置错误（参数、模板校验失败、缺必填字段、空判据、坏 JSON、`--target` 存在但不是文件、`--out-dir` 不可用或写入失败、`--timeout` 非正数或非有限值、`--only` 前缀未匹配任何检查项、`--only`/`--skip` 合并后没有可执行项，包括 `--skip` 单独排空全部检查项） |

## 自测

```bash
python -m pytest audit -q
```
