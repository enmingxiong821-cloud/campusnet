# 远程开机：UU 为什么能做到，以及本项目的 WOL 中继

> 整理日期：2026-12-25。结论先行：UU 远程的「远程开机」不是云端直接给电脑发魔术包，
> 而是在同一局域网里放了一个常开的小程序（路由器插件 / 光猫插件 / NAS 辅助客户端），
> 由它收到云端指令后在 LAN 内发 WOL。电脑自身的网卡与主板 WOL 必须先用好。

## 1. UU 的链路

```
手机 App ──(UU 云)──> 路由器/光猫/NAS 上的 UU 插件（常开、在目标同一 LAN）
                              │
                              └── 二层广播 Magic Packet ──> 目标电脑网卡 ──> 主板开机
```

关键点：

1. **魔术包出不了路由器**。WoL 是二层广播（`FF:FF:FF:FF:FF:FF` + 目标 MAC ×16），
   Tailscale / 公网 / 云服务器都不能直接把它送进目标 LAN。
2. **所以必须有一个 LAN 内的常开设备**。UU 的做法是路由器插件、光猫 OSGi 插件或 NAS 上的
   辅助客户端；社区项目 `coolhpj/uu-remote-wol-router-helper` 明确写了
   「帮助家里常开的路由器或 Linux / NAS 设备，配合网易 UU 远程唤醒已关机的电脑，
   电脑本身需要先设置好 WOL」，并给出 OpenWrt / iStoreOS / 小米 / 华硕 / Docker 的安装方式。
   `jvhuadie/zte-ont-uu-wol` 则是把 UU 插件装进中兴 / 创维光猫的适配工具。
3. **电脑侧要同时满足**：
   - 主板 BIOS：`Wake on LAN` / `Power On By PCI-E` 开启；「断电恢复」设为 Power On（针对断电场景）；
   - 网卡：`WakeOnMagicPacket` 开启；Windows 快速启动关闭（否则「关机」可能是休眠）；
   - `powercfg /devicequery wake_armed` 里能看到该网卡（即「允许此设备唤醒计算机」）；
   - 关机后网卡仍保持供电（主板 ErP 关闭或相应选项允许）。
4. UU 的「关机网络唤醒状态 / 魔术封包唤醒状态 / 允许唤醒此计算机状态」三项，对应的就是
   上面第 3 条的网卡电源管理、Magic Packet 与 `wake_armed` 状态。

## 2. 本项目已有的能力

- `power prep`：检查并尝试修复魔术包唤醒（Windows `Get/Set-NetAdapterPowerManagement`）、
  `powercfg /devicequery wake_armed`、快速启动、BIOS 断电恢复、睡眠超时、远程桌面等。
- `power wake --mac ...`：在 LAN 内发 WOL（支持定向广播）。
- `power off` / `power reboot`：远程关机 / 重启。
- 控制台「设置 → 怎么远程开机」会列出 MAC、广播地址与命令。

## 3. 本项目新增：WOL 中继

`power relay` 在 NAS / 常开小主机 / 有 Python 的路由器上跑一个仅标准库的 HTTP 服务：

```bash
# 中继端（常开设备）
python utils/run.py power relay --token <TOKEN> --allow-mac AA:BB:CC:DD:EE:FF
# 客户端（任何能访问中继的设备）
python utils/run.py power wake --relay http://<中继>:8787 --relay-token <TOKEN> \
  --mac AA:BB:CC:DD:EE:FF
```

- `POST /wake`，JSON `{"mac": "...", "broadcast": "255.255.255.255", "port": 9}`；
- `Authorization: Bearer <TOKEN>`（或 `X-WOL-Token`），`hmac.compare_digest` 比较；
- 只允许全局广播或本机网卡所在网段的定向广播；可选 MAC 白名单；
- `GET /healthz` 免令牌；默认每来源 30 次/分钟；
- 不要把端口直接暴露公网：走 Tailscale / WireGuard / 内网。

手机端不需要本项目 App：任何 HTTP 客户端 POST 上面那个 JSON 即可（把 token 放在
`Authorization` 头里）。

## 4. 参考

- [网易 UU 远程官网](https://uuyc.163.com/)
- [UU 远程使用帮助](https://uuyc.163.com/help)
- [coolhpj/uu-remote-wol-router-helper](https://github.com/coolhpj/uu-remote-wol-router-helper)：
  路由器 / Docker（NAS）辅助设备，README 明确「电脑需先设置好 WOL」「路由器或 NAS 常开」。
- [jvhuadie/zte-ont-uu-wol](https://github.com/jvhuadie/zte-ont-uu-wol)：光猫上的 UU 远程开机助手。
- [JohnTheNerd/WOLRelay](https://github.com/JohnTheNerd/WOLRelay)：Python WOL 中继（ARP 追踪 + HTTP API）。
- [daBONDi/go-rest-wol](https://github.com/daBONDi/go-rest-wol)：HTTP REST WOL 服务。
- [Tailscale: Wake-on-LAN](https://tailscale.com/blog/wake-on-lan-tailscale-upsnap)：官方说明
  Tailscale 本身发不了魔术包，需要 LAN 内设备。
