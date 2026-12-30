# 插件目录（扩展点）

宿主启动后扫描 `plugins/*/plugin.json`（可用 `CAMPUSNET_PLUGIN_DIR` 覆盖目录）。
每个插件一个子目录，包含 `plugin.json` 与入口脚本。

## 清单

```json
{
  "name": "my_probe",
  "kind": "probe",
  "entry": "main.py",
  "timeout": 5,
  "enabled": true,
  "description": "自定义探活"
}
```

- `kind`：`probe` / `login` / `notify` / `speedtest`
  - **宿主自动调用**（钩子）：`probe`（探活路径）与 `login`（登录路径）
  - **仅手动 `plugin run` 执行**：`notify` 与 `speedtest`（宿主目前不会在通知或测速时自动触发）
- `entry`：必须位于插件目录内
- `timeout`：0.1–30 秒，超时即终止子进程
- `enabled`：`false` 时只列出不执行（手动 `plugin run` 同样拒绝）

## 调用约定

宿主在探活与登录两条路径上会把 JSON 写进子进程 stdin：

```json
{"plugin": "my_probe", "kind": "probe", "payload": {"probe_url": "...", "timeout": 5.0}}
```

插件从 stdout 写回一个 JSON 对象；`ok` 缺省为 `true`：

- `probe`（宿主自动调用）：`{"ok": true, "online": false, "status": "portal_page", "detail": "..."}`
- `login`（宿主自动调用）：`{"ok": true, "state": "success", "message": "...", "detail": "...", "terminal": false}`
- `notify` / `speedtest`（仅手动 `plugin run`，宿主不自动调用）：`{"ok": true, "data": {...}}`

非零退出码、stdout 不是 JSON、输出超过 64KB、超时都按失败处理：`probe` / `login` 钩子失败时回退到内置逻辑；`notify` / `speedtest` 没有内置实现，手动 `plugin run`（或 `POST /api/plugins/run`）直接返回失败。

## 隔离边界

`python -I`（忽略 `PYTHON*` 环境变量与用户 site）、最小环境变量、工作目录固定为插件目录、
超时与输出上限、入口必须落在插件目录内。插件仍是同用户权限的普通进程；
只安装自己信得过的脚本，不要从不可信来源拉取后直接启用。

## 命令

```bash
python utils/run.py plugin list
# 示例插件 notify_echo 默认 enabled=false：要手动执行，先把
# plugins/notify_echo/plugin.json 的 enabled 改成 true，否则会报「插件已禁用」
python utils/run.py plugin run notify_echo --payload '{"text":"hi"}'
```
