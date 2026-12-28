# AGENTS.md

## 提交目标

本项目所有提交与推送一律指向：

- 远端：`origin` → `https://github.com/enmingxiong821-cloud/campusnet.git`
- 分支：`main`（上游 `origin/main`）

即 `git push origin main`。不要新建其他远端，不要推到别的仓库。

## 入库红线

以下内容保持本地，绝不 `git add`：

- `config.json`、`*.api-token`、`*.key`、`.campusnet_obf.key`
- `database/*.db`、`database/backup/`
- `_tmp/`、`交付文件/`、`协作记忆/`
- `.coverage`、`*.log`、`nul`

## 测试

```
python -m pytest project/backend/tests detection audit -q
```

必须带上路径：请显式列出测试目录，避免把临时目录/子模块里的测试也收集进来。
`detection` 与 `audit` 是仓库里的另外两个测试目录，漏掉它们会少跑工装用例；
这条命令与 `CONTRIBUTING.md`、`.github/workflows/ci.yml` 一致。
