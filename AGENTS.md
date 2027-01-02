# AGENTS.md

## 提交目标

本项目所有提交与推送一律指向：

- 远端：`origin` → `https://github.com/enmingxiong821-cloud/campusnet.git`
- 分支：`main`（上游 `origin/main`）

即 `git push origin main`。不要新建其他远端，不要推到别的仓库。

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

## 测试

```
python -m pytest project/backend/tests detection audit -q
```

`pyproject.toml` 的 `testpaths` 已把裸 `python -m pytest -q` 限定到
`project/backend/tests`、`detection`、`audit`，与上面显式写目录的命令等价；显式写
出来更醒目。`detection` 与 `audit` 是仓库里的另外两个测试目录，漏掉它们会少跑
工装用例；这条命令与 `CONTRIBUTING.md`、`.github/workflows/ci.yml` 一致。
