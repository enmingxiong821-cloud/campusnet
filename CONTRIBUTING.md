# 贡献指南

校园网自连：电脑有电就自动连校园网，并支持远程开关机、多端使用。后端纯 Python
标准库，运行时零第三方依赖。

## 本地跑起来

```bash
python utils/run.py doctor       # 一键自检运行环境
python utils/run.py serve        # 启动控制台（http://127.0.0.1:2268）
python utils/run.py console      # 在浏览器打开控制台（局域网访问地址与令牌用 access 查看）
```

## 测试

> 本节命令面向 `git clone` 下来的仓库：测试目录（`project/backend/tests`、`detection`、
> `audit`）与 `pyproject.toml` 只随仓库提供。Release 页的源码 zip 不含它们（测试目录在
> 打包时被删、`pyproject.toml` 也不入包），解压后照抄下面的 pytest 命令会报
> `file or directory not found`；要跑测试请 clone 仓库。

```bash
# 后端全量（CI 同款命令，含 detection / audit 测试目录）
python -m pytest project/backend/tests detection audit -q

# 带覆盖率，门禁 90%（CI 用的就是这条；本地 pre-commit 不跑）
python -m pytest project/backend/tests detection audit -q \
  --cov=campusnet --cov-report=term-missing --cov-fail-under=90

# 浏览器扩展
node --check project/frontend/extension/background.js
node project/frontend/extension/test-background.js
```

> `pyproject.toml` 的 `[tool.pytest.ini_options] testpaths` 已把裸 `python -m pytest -q`
> 限定到 `project/backend/tests`、`detection`、`audit`，与上面显式写目录的命令等价；
> 显式写出来更醒目，也方便核对 CI 跑的是同一组目录。`detection` 与 `audit` 是仓库里的
> 另外两个测试目录，漏掉它们会少跑工装用例。

## 提交前检查

建议装一次提交钩子（复用分发扫描，本地拦敏感串与尾随空格）：

```bash
cp utils/pre-commit .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
```

也可全局启用：`git config core.hooksPath .githooks`，再把 `utils/pre-commit` 放到
`.githooks/pre-commit`。钩子命中时只报文件名与规则名，不打印凭据原文。

用 [pre-commit](https://pre-commit.com/) 框架的话仓库根有 `.pre-commit-config.yaml`，
`pre-commit install` 后同样会跑敏感串扫描与 ruff。

## 入库红线

以下内容保持本地，绝不 `git add`（`git add -f` 也不行：CI 的 secrets 作业会按文件名
扫当前树与历史，命中即红；清单与 `.gitignore`、`.github/workflows/ci.yml` 的敏感文件名
门禁同口径）：

- 凭据与本地配置：`config.json`、`*.api-token`、`*.key`、`*.pem`、`.env`、`.campusnet_obf.key`、`utils/local_sensitive.txt`
- 数据库与 TLS：`database/*.db`、`database/backup/`、`database/tls/`、`*.db-wal`、`*.db-shm`、`*.db-journal`、`*.db-*.old-*`、`*.pre-restore-*.bak`
- 签名材料与移动端产物：`key.properties`、`*.jks`、`*.keystore`、`*.apk`、`*.aab`
- 运行日志与失败截图：`.coverage`、`*.log`、`database/logs/`、`*-fail-*.png`、`nul`
- 审计产物：`audit/evidence.json`、`audit/workpaper.md`
- 红线目录与内部资料：`_tmp/`、`交付文件/`、`协作记忆/`、`doc/网络详情-*.md`

本地私有的内网地址 / SSID 这类标识放进 `utils/local_sensitive.txt`（不入库），
分发扫描会据此拦截。

## 提交规范

- Conventional Commits，中文描述，附阶段项号（如 `feat(pair): 扫码配对（D2）`）。
- 一阶段一提交（或几个小提交），不攒大 PR。
- 只推 `origin/main`，不新建远端。

## 如何为本校提规则

新增一所学校从「改代码」变成「加一条数据」：门户规则是一份 JSON
（`project/backend/campusnet/profiles/*.json`，文件名数字前缀即优先级）。投稿链路：

1. 在**未认证**状态下抓取门户登录页：
   ```bash
   python utils/run.py portal-report --url http://<门户地址>/eportal/portal/login
   ```
   它会脱敏成 fixture（默认写 `_tmp/portal-report.html`），再据此识别厂商与字段。
2. 把 fixture 存到 `project/backend/tests/fixtures/`，用回放离线复现：
   ```bash
   python utils/run.py portal-report --replay <fixture 路径>
   ```
3. 加一条规则 JSON 并校验：
   ```bash
   python utils/run.py profiles --validate
   ```
4. 提 PR 时**贴脱敏 fixture + 规则 JSON**，不要贴真实学号/口令/内网地址。

本地私有的内网标识放进 `utils/local_sensitive.txt`（不入库），分发扫描据此拦截。

## 提 issue / PR

- 报故障时贴 `python utils/run.py doctor --json` 的输出——**先脱敏再贴**：把
  `C:\Users\<用户名>\…` / `/home/<用户名>/…` 这类绝对路径里的用户名换成占位，账号标签与
  门户 URL 打码；或改用 `python utils/run.py bundle` 生成的排查包（账号名 / URL / 设置
  已打码，外发前仍请检查 doctor 段里的本机路径）。
- 提规则按上面的「如何为本校提规则」走，优先投稿 fixture 而不是只描述现象。

## 目录速览

```
project/backend/campusnet/   后端（纯标准库）
project/backend/tests/       测试
project/frontend/            Web 控制台 + 浏览器扩展
utils/run.py                 统一入口（规避中文路径）
database/schema.sql          表结构
```
