# 校园网自连
![CI](https://github.com/enmingxiong821-cloud/campusnet/actions/workflows/ci.yml/badge.svg?branch=main)
[![Release](https://img.shields.io/github/v/release/enmingxiong821-cloud/campusnet)](https://github.com/enmingxiong821-cloud/campusnet/releases/latest)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/github/license/enmingxiong821-cloud/campusnet)

校园网掉线自动重连。探活发现断网后，自动登录认证门户把网络接回来。

提供三种形态，随你挑：**Web 控制台**、**命令行**、**浏览器插件**。

- 纯 Python 标准库运行时，3.10+ 装完就能跑
- 自动识别 Dr.COM / 深澜 / H3C / 新网 / 华为 / 锐捷 / 斐讯 / CAS / 深信服 / 城市热点 / 通用 WLAN 等门户；未识别但带登录表单的门户也能直接 HTTP 登录
- 支持 GB2312 / GBK 中文门户（不会解成乱码）
- 登录过程逐阶段实时反馈，不是干等十几秒的黑盒

![控制台概览](doc/images/console-dashboard.png)

---

## 它能做什么、不能做什么

先把责任边界说清楚，能省掉一大半沟通成本：

| 你想要的效果 | 谁来实现 | 怎么做到 |
|---|---|---|
| **通电就自动联网**（含校园网认证） | ✅ 本程序 | 注册自启后随系统拉起，探活发现断网就自动登录门户 |
| **断线自动重连 + 网络质量监控** | ✅ 本程序 | 默认 15 秒探活、掉线后 5 秒即重试；后台每 60 秒采样延迟 / 抖动 / 丢包 / DNS / 门户往返并打分告警 |
| **本机链路提速** | ✅ 本程序 | 网速体检 → 一键调优（TCP 自动调谐 / RSS / ECN / RSC / 拥塞控制 / 系统节流 / 无线节能 / 可选 DNS）→ 多线程测速；可一键恢复默认 |
| **隐身与防追踪** | ✅ 本程序 | 出站指纹统一（UA / Client Hints / Sec-Fetch / Accept-Language）、自动化特征抹除、节奏抖动、日志脱敏（临时文件擦除 `stealth.wipe_file()` 先覆写再删除，已接入 802.1X 临时 EAP XML 与过期浏览器失败截图清理） |
| **远程关机 / 重启** | ✅ 本程序 | 控制台一键操作（关机、重启），需控制台令牌 |
| **远程开机**（机器已经彻底断电） | ⚠️ 硬件 | 软件做不到——断电后机器上没有任何程序在运行 |
| **802.1X / PPPoE 认证** | ✅ 本程序 | 有线 802.1X 走 `netsh lan`（PEAP-MSCHAPv2 配置 + EAP 凭据 + 重连），无线 WPA2-Enterprise 走 `netsh wlan` + `WlanSetProfileEapXmlUserData` 注入凭据（不再弹账号密码框）；PPPoE 走 `rasdial` 拨号，宽带条目可用 `pppoe --create` 自动建（拨号时条目不存在也会先建再拨）。账号 `login_mode` 填 `dot1x` / `pppoe` 即纳入断线自动重连；专有客户端协议仍需厂商软件 |

> **一句话边界**：本程序保证的是「**系统起来之后，网络一定被接回来**」；
> 「**机器要不要起来**」不归软件管。

### 远程开机：三条路线，按「宿舍断电」的现实排序

| 层 | 手段 | 适用场景 | 前提条件 |
|---|---|---|---|
| **L1** | BIOS「来电自启」+ 智能插座断电几秒再上电 | **宿舍晚上断电（首选，也是唯一正解）** | 主板 BIOS 有 `Restore AC Power Loss` / `AC Power Recovery` 之类的选项并设为 **Power On**；宿舍整体断电时，要自带 4G 的插座才能远程控制它 |
| **L2** | 宿舍留一台常开小设备（树莓派 / ESP32 / 旧路由 / 软路由 / NAS）跑本项目的 **WOL 中继**，或直接发 WOL 魔术包 | 机器有电，但处于关机或睡眠；人在外网 | 跳板与目标**必须在同一个二层网段**——WoL 是二层广播，跨不了路由器；中继端口走 Tailscale / WireGuard / 内网，不要直接暴露公网 |
| **L3** | 同网段手机上的 WOL App，或路由器自带插件 | 临时应急 | 手机与目标在同一局域网 |

**为什么远程开机不能只靠软件**：WoL 是二层广播，跨不了路由器；Tailscale 官方也发不了魔术包
先在电脑上跑 `python utils/run.py power prep`：逐项检查网卡魔术包唤醒、`powercfg` 可唤醒设备、
快速启动、睡眠超时、BIOS 断电恢复；`--fix` 会尝试自动修（网卡开关与「允许此设备唤醒」需管理员），
和 UU 安装时勾选的那几项是一回事。

**UU 远程为什么能开机**：它也不是云端直接发魔术包，而是在同一局域网里放了一个常开的小程序
（路由器插件、光猫插件或 NAS 上的辅助客户端）。云端只负责把「唤醒」指令送到这个插件，插件再在 LAN 内发 WOL。
本项目提供同样的模型，且只依赖 Python 标准库：

```powershell
# 在 NAS / 常开小主机 / 有 Python 的路由器上启动中继（令牌自己生成，例如 32 位随机串）
python utils/run.py power relay --token <TOKEN> --allow-mac AA:BB:CC:DD:EE:FF

# 在任意能访问中继的设备上唤醒（手机 App / 另一台电脑 / 计划任务都行）
python utils/run.py power wake --mac AA:BB:CC:DD:EE:FF ^
  --relay http://<中继地址>:8787 --relay-token <TOKEN>
```

中继接受带 `Authorization: Bearer <TOKEN>`（或 `X-WOL-Token: <TOKEN>`）的 `POST /wake`，只允许全局广播或本机网段的定向广播，
可选用 `--allow-mac` 锁死允许唤醒的机器；`GET /healthz` 不需要令牌。手机上也可以用任何 HTTP 客户端调
`POST /wake`（JSON：`{"mac":"AA:BB:CC:DD:EE:FF"}`），不必装本项目的 App。

（[官方博客原文](https://tailscale.com/blog/wake-on-lan-tailscale-upsnap)）。
所以「人在外面、把宿舍已经断电的机器打开」只有 **L1** 一条路；
L2 / L3 解决的是「机器有电但关着」，别当成 L1 的替代品。

---

## 目录

- [它能做什么、不能做什么](#它能做什么不能做什么)
- [快速开始](#快速开始)
- [三种用法](#三种用法)
- [真实校园网怎么配](#真实校园网怎么配)
- [没有掉线环境怎么测](#没有掉线环境怎么测)
- [浏览器插件](#浏览器插件)
- [常见问题](#常见问题)
- [安全说明](#安全说明)
- [开发](#开发)
- [更新日志](CHANGELOG.md)

---

## 快速开始

### 方式〇：一行命令（最省事）

已装 Python 3.10+ 的话，直接粘贴一行：

- **Windows**（PowerShell）：
  ```
  iwr -useb https://raw.githubusercontent.com/enmingxiong821-cloud/campusnet/main/install.ps1 | iex
  ```
- **Linux / macOS**：
  ```
  curl -fsSL https://raw.githubusercontent.com/enmingxiong821-cloud/campusnet/main/install.sh | sh
  ```

它会自动下载仓库、检查 Python、生成桌面快捷方式并跑一遍自检；已装过会走升级分支。
想先看它要做什么，把最后一段换成 `| sh -s -- --dry-run` 预演一遍（不写 `-s --` 的话，
`--dry-run` 会被 sh 当成脚本文件名，直接报「无法打开」）；Windows 侧把 `| iex` 换成
`-OutFile install.ps1` 后手动运行。

### 方式一：一键配置（推荐）

从 GitHub 下载仓库（或 Release 里的 zip），解压后：

- **Windows**：双击 `install.bat`
- **Linux / macOS**：`./install.sh`

它会依次做四件事：检查 Python 版本 → 在桌面生成快捷方式 → 验证可选的浏览器登录依赖 →
跑一遍自检，最后直接告诉你下一步（注册开机自启、添加账号、手机访问）。

运行本体**只用 Python 标准库，不需要装任何依赖**；只有验证码 / CAS 类门户才需要浏览器模式，
那时再跑 `python utils/run.py setup --with-browser`（会下载 Chromium，约几百 MB）。

> 需要 Python 3.10 或更高版本。没有的话先装：
> <https://www.python.org/downloads/>（Windows 安装时记得勾选 "Add python.exe to PATH"）。

### 方式二：手动（已装 Python，想读源码或自己改）

```
git clone https://github.com/enmingxiong821-cloud/campusnet.git
cd campusnet

python utils\run.py serve      # Windows
./utils/start.sh               # Linux / macOS
```

浏览器打开 <http://127.0.0.1:2268>。

> Linux 下若中文显示乱码，先 `export PYTHONIOENCODING=utf-8`。

### 方式三：单文件（免装 Python）

到 [Releases](https://github.com/enmingxiong821-cloud/campusnet/releases/latest) 下载对应平台的文件，
放进一个固定目录后直接运行。它们是同一个程序的单文件打包：

| 平台 | 文件名 |
|---|---|
| Windows x64 | `campusnet-<版本>-windows-x64.exe` |
| Linux x64 | `campusnet-<版本>-linux-x64` |
| Linux arm64 | `campusnet-<版本>-linux-arm64` |
| macOS arm64 | `campusnet-<版本>-macos-arm64` |

- **不需要装 Python**；Windows 下数据库、日志、控制台令牌都落在
  `%LOCALAPPDATA%\campusnet`（不会写进临时解包目录，重启配置不丢），
  Linux/macOS 落在对应的数据目录；
- 用法与命令行版一致：`campusnet setup` 生成桌面快捷方式、`campusnet serve`
  起服务、`campusnet doctor` 自检；
- 自己构建：`python -m pip install pyinstaller` 然后
  `python -m PyInstaller packaging/campusnet.spec --noconfirm`。

Linux/macOS 下载后需要 `chmod +x`，首次运行可能要在系统设置里允许这个来源的程序。

### 方式四：Docker（Linux 服务器 / 软路由 / NAS）

```
docker compose up -d
```

镜像里除了 CPython 就只有仓库文件——运行时是纯标准库，没有第三方依赖那一层，
也就没有依赖锁过期这回事。账号、事件、控制台令牌都在一个卷里（`database/`），
`docker compose down` 不会丢。

> **容器里那份数据是独立的一份。** 卷名叫 `campusnet_campusnet-data`，和你直接在
> 这台机器上跑 `python utils/run.py` 用的仓库 `database/` 是两个地方。之前用命令行
> 或控制台建过号的，`docker compose up -d` 之后控制台里是空的，得重新建号——
> 容器读不到宿主机那份。

默认只把控制台绑在 `127.0.0.1:2268`：令牌是唯一门禁，直接映射到局域网
等于把入口挂出去。手机要连就用 `docker-compose.tailscale.yml`，走 tailnet
而不开局域网端口。

**绑到局域网时加 `--tls`**：`python utils/run.py serve --host 0.0.0.0 --tls`，
没有证书自动在 `database/tls/` 生成 RSA-2048 自签证书（纯标准库，不装 openssl 也能用），
浏览器首次访问点「继续前往」即可；HTTPS 下登录 Cookie 自动带 `Secure`，
同网段抓包看不到令牌和 Cookie。也可以 `--tls-cert` / `--tls-key` 指定自己的证书
（前面有反向代理时，反代加 `X-Forwarded-Proto: https` 同样会带 `Secure`）。
明文 HTTP 绑非回环地址时启动会打印提醒。Docker 里同理：把 `docker-compose.yml` 里那行
`command: ["serve", "--host", "0.0.0.0", "--port", "2268", "--tls"]` 取消注释即可，
证书落在数据卷的 `database/tls/`。

有两件事容器里做不了，需要的话别用容器：

- **远程关机**——容器里 `poweroff` 关掉的是容器，不是宿主机。这个能力用宿主机上的
  系统级服务（见「步骤五」）。
- **发 WOL 魔术包**——广播出不了 docker 网桥，得改成 `network_mode: host`
  （`docker-compose.yml` 末尾有现成的写法）。

---

## 三种用法

### 1. Web 控制台（推荐）

```
python utils/run.py serve
```

打开 <http://127.0.0.1:2268>。

- 添加账号：门户地址、账号密码、登录方式；多网卡多拨可在「绑定网卡」里选网卡（留空走默认路由）
- 一键检测：掉线自动重连，顶部实时显示每个阶段
- 事件日志：完整的探活与登录记录
- 状态徽标：在线 / 掉线 / 登录失败一眼可见
- 网络页：实时质量评分（延迟 / 抖动 / 丢包 / DNS / 门户）与近 1 小时汇总、网速体检 / 一键提速 / 恢复默认、多线程测速（可勾「逐网卡」「IPv6」「上行」「缓冲延迟 / 含上行」或填「绑定网卡名或 IP」）、测速历史表（刷新 / 清空）、IPv6 体检面板（地址、默认出口、探测延迟，可顺带 IPv6 测速）、出口/NAT 检测面板（公网 IP、STUN 映射、NAT 类型）、无线 AP 扫描面板（按信号排序、一键连接已保存 AP）、双网卡主备面板（出口探测、一键切换/恢复）、离线诊断与插件列表
- 账号页：账号行可直接「下线」（调用对应门户注销接口，并暂停自动重连 10 分钟）或「恢复」自动重连；暂停期间状态显示「已下线（暂停重连）」与截止时间

### 2. 命令行

```
# 添加账号
python utils/run.py add \
  --name 宿舍 \
  --portal http://10.0.0.1/eportal/portal/login \
  --username 20240001 \
  --password 你的密码 \
  --password-mode base64

# SRUN 门户要运营商后缀时（登录页账号框是 学号@cmcc 这种）
python utils/run.py add --name 宿舍 --login-mode srun \
  --portal http://10.0.0.55/srun_portal_pc?ac_id=8 \
  --username 20240001 --password 你的密码 --user-type cmcc

# 多网卡多拨：账号绑定网卡，登录 / 探活 / 注销都从该网卡发出
python utils/run.py add --name 双拨-有线 --portal http://10.0.0.1/eportal/portal/login \
  --username 20240002 --password 你的密码 --iface 以太网
python utils/run.py bind                 # 列出账号绑定与当前解析到的地址
python utils/run.py bind 2 WLAN          # 给 2 号账号绑定 WLAN（支持名字子串或本机 IPv4）
python utils/run.py bind 2 --clear       # 解绑，恢复默认路由

# 自动识别门户类型（先按规则与页面特征给候选，依次尝试 srun / ruijie / eportal / drcom / http，最多 3 个）
python utils/run.py add --name 自动识别 --portal http://10.0.0.1/eportal/portal/login \
  --username 20240003 --password 你的密码 --login-mode auto
# 逃生舱：任意附加字段直接注入（可重复，优先于 --extra），如旧版 Dr.COM 的 R1/R3/para
python utils/run.py add --name 旧门户 --portal http://10.0.0.1/eportal/portal/login \
  --username 20240004 --password 你的密码 --login-mode drcom \
  --option R1=1 --option R3=0 --option para=00
# 经典 ACSetting ePortal（华为 AC / 旧版 Dr.COM；未写端口会自动试 80/801/803）
python utils/run.py add --name ACSetting --portal "http://10.0.0.1/eportal/?c=ACSetting&a=Login" \
  --username 20240005 --password 你的密码 --login-mode eportal

# 多网络方案：按 SSID / 网关匹配账号，不匹配时监控跳过（不探活不登录）
python utils/run.py add --name 教学区 --portal http://10.0.0.1/srun_portal_pc?ac_id=1 \
  --username 20240006 --password 你的密码 --login-mode auto \
  --option match_ssid=CAMPUS --option match_gateway=10.128.0.0/16
# Captive Portal API（RFC 8908）：直接查 API 判定是否需要认证（也可 --option captive_api=URL 接到账号上）
python utils/run.py capport --url https://portal.example/api/captive-portal
# 空闲超时阶梯探测：等 N 秒探活一次，测出会话空闲多久掉线（只读探活）
python utils/run.py idle-probe --account 1 --start 1800 --step 900 --max-wait 10800

# 先看当前连的是不是校园网（不建账号）
python utils/run.py add --show-ssid

# 立即检测（掉线会自动登录）
python utils/run.py check

# 主动注销当前会话（按登录方式调门户注销接口），默认暂停自动重连 10 分钟
python utils/run.py logout --account 1
python utils/run.py logout --all --pause 1800   # 全部注销并暂停 30 分钟
python utils/run.py logout --account 1 --pause 0  # 不暂停（监控下一轮会重登）
python utils/run.py logout --account 1 --resume   # 只恢复自动重连

# 列出账号
python utils/run.py list

# 查看日志
python utils/run.py events --limit 20

# 自动发现本网络的门户（掉线状态下最有用）
python utils/run.py discover

# 有线 / 无线网卡总览；--scan 扫描附近 AP；--best/--connect 连信号最好的已保存校园网 AP
python utils/run.py wifi
python utils/run.py wifi --scan
python utils/run.py wifi --best CAMPUS
python utils/run.py wifi --scan --json

# IPv6 体检：本地地址 / 默认出口 / 连通性；--speed 再强制走 IPv6 测一次速
python utils/run.py ipv6
python utils/run.py ipv6 --speed

# 出口体检：公网 IPv4 / STUN 映射 / NAT 映射行为（P2P 打洞可行性）
python utils/run.py egress
python utils/run.py egress --json

# 会话用量：SRUN 门户的已用流量 / 在线时长 / 设备数 / 余额（免凭据）
python utils/run.py usage
python utils/run.py usage --account 1
python utils/run.py usage --json
python utils/run.py usage --save      # 采样入库；跨阈值时只写 warning 事件（不推送通知）
python utils/run.py usage --history  # 最近采样（--limit 50 调整条数）
python utils/run.py usage --summary  # 今日增量（当天采样正差值累加，重连归零不算负）

# DDNS 动态域名：把本机/出口 IPv4 写到 A 记录（密钥加密存库）
python utils/run.py ddns --configure --domain home.example.com --zone ZONE_ID
# 多域名：逗号分隔，共用服务商 / Zone / TTL / 记录类型，--update 逐个更新
python utils/run.py ddns --configure --domain home.example.com,nas.example.com --zone ZONE_ID
# IP 来源：--source local（默认路由）| public（HTTP 出口）| interface（指定网卡/本机地址）| api（自定义接口）| command（执行命令）
python utils/run.py ddns --configure --domain home.example.com --zone ZONE_ID --source interface --source-arg 以太网
python utils/run.py ddns --configure --domain home.example.com --zone ZONE_ID --source api --source-arg https://api.ipify.org
python utils/run.py ddns --configure --domain home.example.com --zone ZONE_ID --source command --source-arg "echo 203.0.113.5"
# Cloudflare：--token API Token + --zone Zone ID
# 阿里云：--provider aliyun --zone example.com --key-id AccessKeyId（密钥走 --token）
# DNSPod：--provider dnspod --zone example.com --key-id SecretId（密钥走 --token）
# IPv6：--record-type AAAA（取 IPv6 默认出口源地址）；通知分类 ddns 可在控制台勾选
# 密钥优先读 CAMPUSNET_DDNS_TOKEN / CAMPUSNET_DDNS_KEY_ID；--source public 用出口公网 IP
python utils/run.py ddns --update --dry-run
python utils/run.py ddns --update
python utils/run.py ddns

# 双网卡主备：列出出口、逐个探测、按接口度量切换默认路由（切换需管理员）；--advice 双链路体检
python utils/run.py failover --status
python utils/run.py failover --status --probe
python utils/run.py failover --advice
python utils/run.py failover --switch 以太网 --dry-run
python utils/run.py failover --auto --primary 以太网 --backup WLAN
python utils/run.py failover --restore

# 802.1X（PEAP-MSCHAPv2）：有线走 netsh lan（装配置 + 写凭据 + 重连），无线 WPA2-Enterprise 走 netsh wlan + 注入 EAP 凭据
python utils/run.py dot1x --status
python utils/run.py dot1x --lan 以太网 --user 学号 --password 密码
python utils/run.py dot1x --wlan eduroam --user 学号 --password 密码

# PPPoE 宽带拨号（rasdial）：条目可自动建在当前用户电话簿（per-user，不需要管理员），拨号时不存在也会先建再拨
python utils/run.py pppoe --status
python utils/run.py pppoe --create --name 宽带连接 --user 学号 --password 密码
python utils/run.py pppoe --list
python utils/run.py pppoe --name 宽带连接 --user 学号 --password 密码
python utils/run.py pppoe --name 宽带连接 --disconnect
python utils/run.py pppoe --delete --name 宽带连接

# 一键自检：端口、数据库、令牌权限、开机自启动、探活结果
python utils/run.py doctor

# cURL 抓包回放：浏览器 F12 登录一次 → 右键 Copy as cURL → 写入账号（JS 渲染、无表单门户也能登）
python utils/run.py curl --file login.curl --account 1 --apply
# 检查并下载最新版本（按平台挑资产，校验 sha256）
python utils/run.py update --check
python utils/run.py update --download .

# 生成故障排查包（doctor + 最近事件 + 脱敏设置 + 日志尾部）
python utils/run.py bundle --out campusnet-bundle.zip

# 整库备份 / 恢复（db-backup 走 sqlite3 backup API，WAL 未 checkpoint 的改动一并带走；
# 恢复先对备份做完整性检查并原子替换，请先停服务）
python utils/run.py db-backup --out campusnet-backup.db
python utils/run.py db-restore campusnet-backup.db

# 桌面一键快捷方式（在桌面生成一个「校园网自连」菜单快捷方式，双击即用）
python utils/run.py shortcut

# 手机 / 平板怎么连上这台电脑（地址 + 令牌一次列清）
python utils/run.py access

# 浏览器打开控制台 / 查看最近日志
python utils/run.py console
python utils/run.py logs --lines 40

# 配好失败通知后，先发一条测试通知确认链路能通
python utils/run.py notify

# 换机 / 重装系统前导出账号（口令保护），新机器上再导入
python utils/run.py cred export --out creds.json
python utils/run.py cred import --file creds.json

# 网络质量：采样一次 / 看历史 / 每 30 秒持续观察
python utils/run.py quality
python utils/run.py quality --history 20
python utils/run.py quality --watch 30

# 网速体检（只读）→ 一键提速 / 含 DNS / 恢复 Windows 默认
python utils/run.py tune
python utils/run.py tune --fix
python utils/run.py tune --fix --dns
python utils/run.py tune --fix --max          # 激进档：再关网卡节能与每接口延迟 ACK/Nagle、调网卡高级属性（非管理员会自动弹 UAC 提权重跑）
python utils/run.py tune --restore
python utils/run.py tune --restore --max

# 多线程并发测速（下行 Mbps）
python utils/run.py speedtest
python utils/run.py speedtest --streams 8 --seconds 6
python utils/run.py speedtest --max          # 榨干模式：4→8→16 流逐档加码，直到吞吐不再上涨
python utils/run.py speedtest --multi        # 多源并发聚合：流摊到 Cloudflare/OVH/Tele2，吞吐相加
python utils/run.py speedtest --max --multi  # 榨干 + 多源一起上
python utils/run.py speedtest --bufferbloat  # 空载/满载网关延迟与 A–F 分级（边下载边 ping）
python utils/run.py speedtest --bind 以太网  # 绑定指定网卡（名字或本机 IPv4）的源地址测速
python utils/run.py speedtest --per-interface  # 每块物理网卡各绑源 IP 测一遍，比较各出口吞吐
python utils/run.py speedtest --ipv6        # 强制走 IPv6（只解析 AAAA）测速
python utils/run.py speedtest --upload      # 测上行（POST 灌数据到 Cloudflare __up 端点）
python utils/run.py speedtest --both        # 先测下行再测上行
python utils/run.py speedtest --history --limit 20   # 最近 20 条测速历史（每次测速成功自动记一条）
python utils/run.py speedtest --clear-history

# 离线原因分层（只读）；--mtu 追加 RFC 1191 路径 MTU 二分探测
python utils/run.py diagnose --json
python utils/run.py diagnose --mtu --target 198.18.0.2 --json

# 网络修复：清 DNS/ARP 缓存；--all 再重取 DHCP 租约；--reset 重置 Winsock/TCP-IP 栈（非管理员自动 UAC 提权重跑）
python utils/run.py repair
python utils/run.py repair --all
python utils/run.py repair --reset

# 插件扩展点：列出 / 手动执行（插件目录见 plugins/README.md）
# 示例插件 notify_echo 默认 enabled=false（只列出不执行，手动 run 也会拒绝）；
# 要先跑它，先把 plugins/notify_echo/plugin.json 的 enabled 改成 true
python utils/run.py plugin list
python utils/run.py plugin run notify_echo --payload '{"hello":"world"}'

# 启动后台监控
python utils/run.py serve
```

### 3. 浏览器插件

见 [浏览器插件](#浏览器插件)。

### 4. 网络质量、网速体检与测速

**质量监控**和**提速**是两条独立的线，各自可关、可回退：

| 能力 | 入口 | 做什么 |
|---|---|---|
| 质量采样 | 后台默认每 60 秒；`quality`；`POST /api/quality/sample` | 对门户主机 ICMP（没配门户时退回默认网关）测延迟 / 抖动 / 丢包；ping 不到时用门户 TCP 往返顶上延迟与丢包（不设抖动），再不行在外网探针在线时改用其 HTTP 往返耗时计分；另测 DNS 解析、门户 TCP 建连、外网探针 |
| 质量评分 | `score_of()` | 满分 100：丢包每 1% 扣 0.6（上限 60，100% 判「断」）、延迟超 10 ms 每 ms 扣 1.5（上限 30）、抖动超 3 ms 每 ms 扣 3（上限 15）、DNS 超 20 ms 扣 0.2/ms（上限 10）、门户超 30 ms 扣 0.25/ms（上限 10）、外网探针 HTTP 往返（含建连）超 100 ms 每 ms 扣 0.15（上限 15）；≥85 优 / ≥70 良 / ≥50 一般 / 其余 差 |
| 低分告警 | 设置项 `quality_alert_score`（默认 50）、`quality_alert_after`（默认 3 次） | 连续 N 次低于分数线写 warning 事件并可按通知渠道推送（`notify_events` 含 `quality`）；恢复后写 info 事件 |
| 网速体检 | `tune`；`GET /api/speed` | 物理链路协商速率、无线信号 / 协商速率、TCP 全局参数（自动调谐 / RSS / ECN / 时间戳 / 启发式 / RSC / 节奏整形 pacing / SYN 重试次数）、TCP 拥塞控制算法（cubic）、`NetworkThrottlingIndex`、`SystemResponsiveness`、`NonBestEffortLimit`、无线网卡节能模式、当前 DNS 与候选 DNS 实测延迟 |
| 一键提速 | `tune --fix`；`POST /api/speed/fix {confirm:true}` | 应用 netsh / 注册表 / powercfg 可逆设置；`--dns` 额外把承载默认路由的接口首选 / 备用 DNS 换成实测最快的两个公网 DNS（仅对自动获取 DNS 的接口生效；接口当前是静态 DNS 时该项会失败并提示，不会改动）；`--max` 激进档再关网卡电源管理、调网卡高级属性（关中断合并 / 节能以太网 / 环保节能 / Power Saving Mode，RSS 队列与收发缓冲区调到驱动允许的上限，驱动没暴露的项自动跳过）、给本机 python 流量加 QoS DSCP 46（EF），并在活动的物理网卡接口上写 `TcpAckFrequency=1` / `TCPNoDelay=1` / `TcpDelAckTicks=0`，同时开 `pacingprofile=always`、`maxsynretransmissions=2` |
| 恢复默认 | `tune --restore`；`POST /api/speed/fix {confirm:true, restore:true}` | TCP 参数回 default、删除写过的注册表值、无线节能回 1；DNS 只恢复 `tune --fix --dns` 记录且有备份的那张网卡（从未跑过 `--dns` 时不碰任何 DNS），不再把所有网卡一起清成 DHCP；`--max` 同时删除低延迟注册表值、把网卡高级属性重置回驱动默认（`Reset-NetAdapterAdvancedProperty`），并恢复网卡电源管理、pacing 与 SYN 重试次数 |
| 多网卡多拨 | `add --iface`；`bind`；`GET/POST/PUT /api/accounts`；`GET /api/network/interfaces` | 账号可绑定网卡名（精确 / 子串）或本机 IPv4；HTTP 系登录（http / srun / drcom / ruijie）、探活、SRUN 的 `ip` 参数、手动登录与注销全部从该网卡的源地址发出（urllib `source_address`），一块网卡一个账号互不顶号；浏览器登录与 PPPoE/802.1X 不走这条链路；网卡解析失败直接判 `failed` 并跳过登录，绝不退回默认路由；留空行为与旧版完全一致；schema v9 新增 `accounts.interface`，控制台账号表单带网卡下拉、列表显示绑定 |
| 自动识别登录 | `login_mode=auto`；`add --login-mode auto`；控制台登录方式选「自动识别」 | 打开门户页按 profiles + 正文特征识别厂商，候选顺序（最多 3 个）逐个尝试：srun / ruijie / eportal / drcom / http，命中即停；凭据被拒（terminal）立即停手；按规则自动采用建议的密码编码；注销同理按 URL 特征挑协议并退回通用注销；CLI `--option KEY=VALUE`（可重复）任意注入附加字段（如 Dr.COM 旧版 `R1/R3/para`），优先于 `--extra` |
| 经典 ePortal（ACSetting） | `login_mode=eportal`；profile `eportal-acsetting` | 旧一代 Dr.COM / 华为 AC：`POST {origin}/eportal/?c=ACSetting&a=Login&wlanuserip=…&mac=…`，表单 `DDDDD/upass/R1/R2/R3/R6/para/0MKKey`（`R1/R3/para` 可用 `--option` 覆盖）；`Msg=00` 成功、`msga` 为原因；门户地址未写端口时按 80 → 801 → 803 依次尝试；`discover`/`auto` 命中 `acsetting`/`DDDDD` 时建议 `eportal` |
| 暂停时段 | 设置项 `quiet_hours`；控制台「暂停时段」输入框 | 形如 `23:30-07:00`（可跨午夜）；窗口内掉线只探活不自动登录，状态记 unknown 不计失败，一天一条事件；窗口结束自动恢复；`--force-login` 与手动登录不受限制；`PUT /api/settings` 校验格式 |
| Dr.COM 旧版兼容 | `login_mode=drcom` | 取不到 `loadConfig` 的 `rcn` 令牌时不再直接判死：按旧版 ePortal JSONP 直接请求 `portal/login`（不带 rcn 参数），响应判定沿用 `result/ret_code/msg`；`detail` 标注 `rcn=yes/no` |
| SRUN 页面提示嗅探 | `login_mode=srun` | 抓门户页解析 `CONFIG.ip` 时顺带记录 `ac_id` 与 `enc`（`srun_*`，15 秒 TTL 进程内缓存）；`ac_id` 优先级：附加字段 > URL 查询串 > 页面 > 默认 1；`enc` 优先级：附加字段 > 页面 > `srun_bx1` |
| 302 跳转参数抓取（ePortal） | `login_mode=eportal`；自动模式 | 探活被 302 到门户时从跳转地址查询串抓 `wlanuserip/wlanacip/wlanacname/mac`（`userip` 也映射到 `wlanuserip`），按「精确地址 → 去查询串 → origin」三级索引缓存 15 秒并按绑定源地址隔离（不同网卡账号互不串）；`eportal` 登录自动带入，`--option` / 附加字段覆盖（显式 `ip` / `user_ip` 会盖掉抓到的 `wlanuserip`）；解决网关报「源IP与重定向地址中用户IP不一致」 |
| Captive Portal API（RFC 8908） | 附加字段 `captive_api=URL`；CLI `capport --url URL` | 监控先 GET 该 API（`Accept: application/captive+json`）：`captive=false` 直接判在线不探活（仍按 `session_keepalive` 周期保活）；`captive=true` 直接按掉线登录，`user-portal-url` 在账号没填门户或开了 `capport_prefer_user_url` 时替代门户地址，其查询串里的 `wlanuserip/wlanacip/wlanacname/mac` 也会记给 ePortal；API 不可用回退普通探活；`--force-login` 不走捷径；`--option capport_insecure=1` 接受自签 HTTPS；DHCP option 114 原始报文仍需抓包/管理员权限，地址用附加字段显式给出 |
| 多网络方案匹配 | 附加字段 `match_ssid` / `match_gateway` | 按当前 Wi-Fi SSID（关键字，只按逗号分隔——SSID 可带空格；不区分大小写）与默认网关（CIDR 或前缀，逗号分隔）匹配账号；网关取通向门户的默认路由（按绑定网卡 IPv4 / 门户路由出口定位，跳过 Clash/Mihomo TUN 的 198.18.0.0/15 虚拟网关）；两类都配按 AND；不匹配当前网络的账号在网卡解析前就跳过（不探活不登录），状态记 unknown（`skipped=true`，不参与「连通未确认」升级），同一网络状态只写一条事件；配了 `wifi_auto_connect` 时先连回校园网再匹配；`--force-login` 不受限 |
| 空闲超时阶梯探测 | CLI `idle-probe --account ID` | 「等 N 秒 → 探活」阶梯（默认 1800 起、每轮 +900、上限 10800，`--factor` 可改乘数；`--start` 不能大于 `--max-wait`），测出会话空闲多久掉线并打印区间（如 `1800~2700 秒`），用于设置 `session_keepalive_interval`；只读探活、不发登录请求，绑定网卡的账号也从该网卡探活；测之前先停掉后台监控（它每轮探活会刷新会话） |
| Windows Toast 通知 | 设置项 `notify_channel=toast`；控制台通知渠道选「Windows 通知（Toast）」 | 本机弹出 Windows 原生通知，不需要 key / URL；用系统自带 PowerShell 5.1 调 WinRT `ToastNotificationManager`（`ToastText02` 模板），文本经环境变量传入不走命令行；非 Windows / 被系统拦截 / 超时返回失败但不影响监控 |
| 接口变化即时叫醒 | 监控循环内建（Windows） | `netwatch.py` 用 `iphlpapi.NotifyIpInterfaceChange(AF_INET)` 注册回调，接口 up/down 时 set 叫醒事件，等待阶段立刻返回、下一轮检测提前（不用干等 15 秒轮询）；非 Windows 或注册失败退回纯定时轮询；`stop()` 同样 set 叫醒事件立即退出；回调只 set Event，不阻塞 |
| 故障排查包 | CLI `bundle --out campusnet-bundle.zip [--events N] [--lines N] [--json]` | 打一个 zip：`info.json`、`doctor.json`、最近事件、脱敏 `settings.json`（key/url/token/密码类打码）、脱敏 `accounts.json`（用户名打码、附加字段里的 capture/header/token 类整项打码）、最近 3 个日志文件尾部（`--lines` 行）；不带数据库与真实凭据 |
| cURL 抓包回放 | CLI `curl --text/--file ... [--account ID --apply]` | 浏览器 F12 手动登录一次，复制登录请求为 cURL（bash `\` 续行与 cmd `^"` 风格都认）：解析提交地址 / 方法 / 请求头 / 字段（urlencoded、扁平 JSON、原始正文），按值或字段名认出账号 / 密码字段并替换成 `[[USER]]` / `[[PW]]` / `[[PW_B64]]` / `[[PW_MD5]]` 占位符，模板里不留明文；`--account ID --apply` 写入账号（`portal_url` 取 Referer 或提交地址上一级目录，写 `username_field` / `password_field` / `extra_fields.capture`，`login_mode=http`）。`http_login` 见到 capture 就走 `capture_login` 回放：先 GET 门户落地页建 Cookie，再按抓包头与字段提交，JS 渲染、没有 `<form>` 的门户也能登；`auto` 模式直接只跑 `http` 回放 |
| 版本更新 | CLI `update [--check] [--download [DIR]] [--asset 名字]` | 读 GitHub 最新 Release 与 `__version__` 对比提示有无更新；`--download [DIR]` 按平台挑资产（windows-x64.exe / linux-x64 / linux-arm64 / macos-arm64），先写 `.part` 再按 Release API 的 `digest`（sha256）校验、失败删除；Release 未给 digest 时先找同名 `*.sha256` 旁路资产，仍没有则直接拒绝保存（退出码 1、不落盘未校验文件）；`--asset 子串` 可指定 `.zip` / `.apk` 等；不自动替换正在运行的程序 |
| 主动注销 | `logout`；`POST /api/accounts/{id}/logout` | 按 `login_mode` 调门户注销：SRUN `action=logout` + `rad_user_info` 复核、Dr.COM `/portal/logout`、锐捷 `InterFace.do?method=logout`、通用 HTTP 门户自动找「注销 / 下线 / logout」链接或表单、PPPoE `rasdial /disconnect`、无线 802.1X `netsh wlan disconnect`；注销后用探活确认是否真离线。默认暂停自动重连 600 秒（API 传 `pause_seconds`），`--resume` / `POST /api/accounts/{id}/resume` 立即恢复；`GET /api/accounts` 返回 `paused_until` / `pause_remaining` |
| 会话用量 | `usage`；`GET /api/usage`；`POST /api/usage/sample`；`GET /api/usage/history`；`GET /api/usage/summary` | SRUN 门户 `rad_user_info` 免凭据读取本机会话：已用流量（`sum_bytes`）、在线时长（`sum_seconds`）、在线设备数、余额原始值（`user_balance` / `wallet_balance`，各校单位不同不换算）；`--account` 指定账号、`--json` 结构化输出；`--save` 采样入库，`usage_alert_balance`（余额原始值）/ `usage_alert_used_gb`（已用 GB）只在跨阈值时写 warning 事件到事件表（不推送通知渠道）；监控按 `usage_sample_interval`（默认 1800 秒，0=关闭）自动只采启用账号；`--history` 看最近采样（`max_usage_samples` 控制保留条数），`--summary` / `GET /api/usage/summary` 看今日增量（当天相邻采样正差值累加，重连归零不计负）；其他登录方式明确返回「没有通用用量接口」 |
| 动态域名 DDNS | `ddns`；`GET /api/ddns`；`POST /api/ddns/update` | 取本机默认路由 IPv4（`--source local`）或 HTTP 出口公网 IP（`--source public`），新建/更新 A 记录；`--record-type AAAA` 改走 IPv6 默认出口源地址、写 AAAA 记录；**`--domain a.example.com,b.example.com` 支持多域名**，共用服务商 / Zone / TTL / 记录类型，逐域更新，单域失败不阻塞其余（CLI 退出码 1、`results` 逐域结果）；**`--source local|public|interface|api|command`**：`interface --source-arg 以太网` 取指定网卡（名字子串或本机地址），`api --source-arg https://...` 从自定义接口响应（纯文本 / JSON / `ip=x`）里挑地址，`command --source-arg "命令"` 执行命令并从 stdout 挑地址（超时 1–10 秒，失败报退出码、不回显命令）；更新成功可按 `notify_events` 的 `ddns` 分类走通知；支持 Cloudflare（`--zone` 填 Zone ID + `--token`）、阿里云 DNS（`--zone` 主域名 + `--key-id` AccessKeyId + `--token` AccessKeySecret，RPC HMAC-SHA1 签名）、DNSPod（`--zone` 主域名 + `--key-id` SecretId + `--token` SecretKey，TC3-HMAC-SHA256 签名）；密钥经 `crypto.obfuscate` 加密存 settings（也可用 `CAMPUSNET_DDNS_TOKEN` / `CAMPUSNET_DDNS_KEY_ID`），状态接口只回是否已保存；IP 未变跳过，`--force` 强制，`--dry-run` 只预览；监控按 `--interval`（默认 300 秒，最小 30）自动更新，失败写 warning 事件 |
| 双网卡主备 | `failover`；`GET /api/failover`；`POST /api/failover/switch`；`POST /api/failover/restore` | 列出有 IPv4 默认网关的物理出口（VPN/TUN 默认排除）；`--probe` 绑到各网卡源地址做 TCP 探测；`--switch 网卡|IP` 把目标接口度量压到 1、其它网关网卡抬到 50；`--auto --primary/--backup` 按探测结果自动选主/备；切换前保存原度量，`--restore` 写回。改度量需管理员；只影响新连接；`--advice` 双链路体检（只读）：默认出口/备用角色、TUN(fake-IP) 接管与 Windows 不能跨网卡叠加带宽的结论；有两条物理链路时 `split` 字段给出按本机备用网关/ifIndex 生成的 `route -p add` 分流示例与 `route -p delete` 撤销命令（最长前缀优先于 metric，多网卡必须带 `if`）；`--probe` 遇代理 TUN 的 fake-IP 解析会改用网卡自己的 DNS 直查真实地址 |
| 无线 AP | `wifi --scan`；`wifi --best/--connect`；`GET /api/wifi/scan`；`POST /api/wifi/connect` | 解析 `netsh wlan show networks mode=bssid`（中英文标签），列出 SSID / BSSID / 信号 / 频段 / 信道 / 认证；同一 SSID 多 BSSID 逐个列；`--best` 按信号 + 5GHz 加权挑最佳**已保存** AP 连接；`--min-signal` 过滤弱信号，`--no-prefer-5g` 关闭 5G 加权 |
| 出口体检 | `egress`；`GET /api/egress` | 本地出口 IPv4、HTTPS 公网 IP（Cloudflare trace / ipify 回退）、STUN Binding 拿到 NAT 映射；同一 socket 问多个 STUN 服务器，映射一致判 `endpoint-independent`（打洞成功率高），同 IP 不同端口判 `address/port-dependent`（对称 NAT），不同 IP 判多出口；UDP 被拦时仍给出 HTTP 公网 IP；代理 TUN（198.18.0.0/15）接管默认路由时 `local_ipv4` 改报物理网卡 IP，结果带 `tun: true` / `tun_local_ipv4`，note 与 CLI 行说明公网 IP / STUN 映射反映的是代理出口的 NAT，不是校园网直连出口。`--json` 输出结构化结果 |
| IPv6 体检 | `ipv6`；`ipv6 --speed`；`GET /api/ipv6` | 列出本机可用 IPv6 地址（`Get-NetIPAddress`，滤掉链路本地 / 回环 / 组播）、对 IPv6 字面量 UDP connect 找默认出口源地址、对 Cloudflare / Google / Quad9 的 IPv6 地址做 TCP 握手计时；任一探测通即 `ok`，并给出延迟最低的目标；`--speed` 再走 `speedtest_ipv6` 强制 IPv6 测速 |
| 并发测速 | `speedtest`；`POST /api/speed/test` | 默认 4 流 × 6 秒下载，内置 Cloudflare / OVH / Tele2 三个候选源依次重试；可用 `speedtest_url` 设置或 `--url` 指定；`--max`（API 传 `max: true`）为榨干模式——并发流 4→8→16 逐档加码，吞吐增幅 <5% 即停，返回每档梯度与最佳档；`--multi`（API 传 `multi: true`）把并发流轮询摊到全部镜像、吞吐相加，可与 `--max` 同用；`--bufferbloat`（API 传 `bufferbloat: true`）空载 ping 网关 → 边下载边 ping，返回 `idle_ms` / `loaded_ms` / `bloat_ms` / `grade`（A ≤5 ms、B ≤30、C ≤60、D ≤100、F 以上）；`--bloat-upload`（API 传 `bloat_upload: true`，配合 `--bufferbloat`）再跑一轮上行负载（灌 `__up`）并同样采样网关延迟，两个方向取延迟增量更差的一边评级，另返回 `download_*` / `upload_*` 明细与 `worst_direction`；`--upload`（API 传 `upload: true`）每条流一条 keep-alive 连接、每轮 POST 16 MiB 到 Cloudflare `__up`，测上行吞吐；`--both`（API 传 `both: true`）先下行再上行（API 的 `upload: true` 与 CLI 的 `--upload --url` 一致：给了 `url` 就作为上传端点，不给才用默认 `__up`；`both: true` 的下行可带 `url`、上行固定用默认上传端点），历史拆成两条记录（kind `upload` / `download`）；`--ipv6`（API 传 `ipv6: true`）只解析 AAAA、强制走 IPv6 连接测速（本机没有 IPv6 路由时报错而不是静默回落 IPv4，历史 kind 记 `ipv6`）；`--bind 网卡|IP`（API 传 `bind`）把每条连接绑到该网卡的源地址上测速（代理 TUN 接管默认路由、系统 DNS 只给 198.18.0.0/15 fake-IP 时改用该网卡自己的 DNS 查真实地址，Windows 上再补 `IP_UNICAST_IF`；多候选并发没跑出数据时补跑未被流覆盖到的候选），`--per-interface`（API 传 `per_interface: true`）对每块物理网卡各测一遍并给出最佳出口（只有该网卡有到目标的链路时才能测出数据，否则那行记错误）；每次成功测速（含 API）自动写入 `speed_tests` 表，`speedtest --history [--limit N]` / `GET /api/speed/history` 查看，`--clear-history` / `POST /api/speed/history/clear` 清空 |

能改的是本机协议栈与系统策略；**校园网账号侧的限速软件改不了**——体检里的 `link` 项会在链路只协商到百兆或无线速率过低时点出来。所有修改项都需要管理员权限（Windows），`/api/speed/fix` 强制要求请求体带 `confirm: true`。

```
GET  /api/quality?limit=60&minutes=60
POST /api/quality/sample
GET  /api/speed
POST /api/speed/test        {"url": "", "streams": 4, "seconds": 6}
POST /api/speed/fix         {"confirm": true, "dns": false, "restore": false}
GET  /api/diagnose?mtu=0&mtu_target=   # 离线诊断：网卡/网关/DNS/门户哪层断了；mtu=1 加测路径 MTU
GET  /api/plugins           # 列出插件与加载错误
POST /api/plugins/run       {"name": "notify_echo", "payload": {}}
```

新增设置项：`quality_enabled`、`quality_interval`、`quality_alert_score`、`quality_alert_after`、`speedtest_url`。

### 4.1 会话保持（少重登）

| 能力 | 入口 / 位置 | 做什么 |
|---|---|---|
| Cookie 持久化 | `session.py` + `portal_sessions` 表（schema v7） | 登录成功后把门户 Cookie 用 `crypto.obfuscate` 加密落库；下次登录前装回 `CookieJar`，门户会话还在时直接走成功页 |
| 通用会话复核 | `portal.session_state()` + `monitor._portal_recheck()` | 探活失败时，非 SRUN 门户也会带 Cookie 打开门户页：返回登录表单 → 会话没了；跳成功页 / 显示已认证 → 跳过重复登录（状态记为 UNKNOWN，不误判掉线） |
| 会话保活 | `session_keepalive`（默认开）、`session_keepalive_interval`（默认 300 秒） | 后台循环在线时周期碰一下门户会话；门户说无会话只记 warning，不把在线判成掉线 |
| 每日登录上限 | `daily_login_limit`（默认 60，0 关闭） | 单账号每日登录尝试硬上限，达到后跳过登录；`--force-login` 人工放行 |

覆盖的模式：`http`（表单门户）、`drcom`、`ruijie` 会读写 Cookie；`srun` 走 challenge 不依赖 Cookie，但会话复核/保活同样生效。

### 5. 隐身、反检测与隐私脱敏

所有出站请求（门户、探活、SRUN、Dr.COM、锐捷、发现、测速）统一走 `stealth.py` 的指纹层：

| 维度 | 做法 | 设置项 / 开关 |
|---|---|---|
| 浏览器指纹 | `stealth_profile` 取 `chrome` / `edge` / `firefox` / `random`；同一组 UA、`Accept-Language`、`Accept-Encoding`（`gzip, deflate`）、`sec-ch-ua`、`Sec-Fetch-*` 保持一致；`random` 在进程内固定一个档位，不会每个请求换脸 | `stealth_profile`（默认 `chrome`） |
| 浏览器自动化 | Playwright 上下文注入 `locale=zh-CN`、`timezoneId=Asia/Shanghai`、随机视口、`navigator.webdriver` 抹除脚本 | 自动 |
| 请求节奏 | 监控循环等待时间加 ±15% 抖动，避免固定节拍 | `stealth_jitter_pct`（生效范围 0–50，默认 15；API 与控制台都放行 0–100，输入超过 50 会被原样保存但运行时按 50 生效） |
| 日志脱敏 | 事件、日志、异常里的密码、`{MD5}`/`{SRBX1}` 密文、`passwd=`/`token=` 等键值、`Authorization`/`Cookie` 头、门户 URL（`/eportal/`、`/cgi-bin/`）的查询串与敏感查询参数（`passwd`/`token`/`rcn` 等）统一替换为 `[REDACTED]`；本机家目录路径（`Path.home()`）替换为 `~` | `stealth_redact`（默认开） |
| 网络地址 | 可选把日志里的 IPv4 与 MAC 一并打码（分别替换为 `[IP]` / `[MAC]`） | `stealth_mask_network`（默认关） |
| 临时文件 | `stealth.wipe_file()` 先覆写再删除；生产调用点：802.1X 临时 EAP 用户数据 XML（`dot1x`）与过期浏览器失败截图清理（`logging_setup`） | — |

环境变量可覆盖默认值：`CAMPUSNET_STEALTH_PROFILE`、`CAMPUSNET_STEALTH_JITTER`、`CAMPUSNET_STEALTH_REDACT`、`CAMPUSNET_STEALTH_MASK_NETWORK`。
设置项没写过时用环境变量；写过之后以库里的值为准，保存设置后立即生效，无需重启。

```
PUT  /api/settings   {"stealth_profile":"firefox","stealth_jitter_pct":15,"stealth_redact":true,"stealth_mask_network":false}
```

研究底稿与公开来源见 [doc/深度研究-隐身反检测与门户协议.md](doc/深度研究-隐身反检测与门户协议.md)。

---

## 真实校园网怎么配

### 步骤一：确认处于掉线状态

```
python utils/run.py check
```

显示 `online`（或本次 `logged_in`）说明网络已通，此时配置不影响真实登录流程。
显示 `FAIL` 表示仍未放行 / 登录失败，不能当成功信号。
要测真实门户，请保持与校园网的物理连接，退出门户会话（或等会话过期）进入未认证态；
不要拔网线 / 断 Wi-Fi——那样门户也不可达，`discover` 会找不到门户。

### 步骤二：自动发现门户

**在掉线状态下**运行：

```
python utils/run.py discover
```

它会扫描本机网关的常见门户路径、识别厂商、提取表单字段名，然后打印出可直接复制的一键建号命令：

**有线 + 无线都覆盖**：同时在线时会枚举每块物理网卡（以太网 / WLAN）分别推导网关并逐个扫描，
默认路由出口那块优先；挂着 VPN / TUN 时也不会拿虚拟网卡的地址去猜网关。发现报告里会逐块
打印 `网卡: 名称 IP → 网关候选`，哪条链路没扫到一目了然（`python utils/run.py wifi` 可单独看）。

```
探活状态: redirected (HTTP 302 -> http://10.0.0.1/eportal/portal/login)
跳转到门户: http://10.0.0.1/eportal/portal/login

找到 1 个门户候选：

[1] Dr.COM  HTTP 200
    地址   : http://10.0.0.1/eportal/portal/login
    标题   : Dr.COM 认证系统 - 深澜网络
    账号框 : DDDDD
    密码框 : upass
    提交路径: /eportal/portal/login
    建议方式: login_mode=drcom password_mode=base64
    隐藏域 : user_ip, user_mac, 0MKKey

一键建号命令（用最佳候选，参数已写入 C:\Users\<你>\AppData\Local\Temp\campusnet-add-args.json）
在 cmd 或 PowerShell 中粘贴这一行执行：
  python "C:\Users\<你>\AppData\Local\Temp\campusnet-add.py"
脚本里的参数（仅作查看；不要手动拼成命令行）：
  add --name 我的校园网 --portal ... --username '<学号>' --password '<密码>' --password-mode base64 --login-mode drcom ...
```

示例里的厂商名取自 `project/backend/campusnet/profiles/*.json` 的 `name`（Dr.COM 规则就是
`Dr.COM`，门户页面标题里才带「深澜网络」），`建议方式` 的 `login_mode` 取自同一规则的
`login_mode`（Dr.COM → `drcom`）。Windows 下 `discover` 不再直接打印整行
`python utils/run.py add ...`（门户可控的字段名 / 隐藏域值进命令行不安全），而是把参数写进
`%TEMP%\campusnet-add-args.json`、在同目录生成固定内容的驱动脚本 `campusnet-add.py`，
只打印一条只含固定路径的执行命令；非 Windows（或 Windows 下写脚本失败）才打印单行
`python utils/run.py add ...` 形式。

### 步骤三：建号并验证

```
python utils/run.py check
```

### 步骤四：常驻运行

```
python utils/run.py serve
```

### 步骤五：开机自启动（可选）

```
# 查看当前状态
python utils/run.py bootstart status

# 注册：登录后自动拉起服务与监控
python utils/run.py bootstart install

# 移除
python utils/run.py bootstart uninstall
```

上面这条默认注册的是「**登录后**自动拉起」。如果你的目标是**有电就自动连**——
机器重启后停在登录界面也要完成认证（宿舍台式机远程使用就是这个场景），用计划任务模式：

```
python utils/run.py bootstart install --mode task
```

它会注册一个「开机触发、无论是否登录都运行」的 Windows 计划任务，执行时向你索取
一次当前账户密码：你输入的那次不进命令行（命令行字符串会出现在进程列表里），
而是经子进程环境变量交给 PowerShell，再由任务计划程序存进自己的凭据库。
同机同用户的其他进程理论上仍能读到那个环境变量。
**不想输账户密码就直接回车**：程序改用 S4U 方式注册（`New-ScheduledTaskPrincipal
-LogonType S4U`），不在系统里保存任何密码，同样开机即运行。已在本机实测 S4U 任务
能解密库里 DPAPI 保护的账号密码并完成 SRUN 直登；它唯一的限制是访问需要凭据的
远端共享时不带凭据。`status` 会告诉你当前生效的是哪种载体。

Web 控制台的「设置」页也有对应开关：「开启 / 关闭」注册的就是下表这几种用户级载体。
Windows 上还会多出一行「免登录启动」——在浏览器里填一次当前账户密码即可注册计划任务，
等价于命令行那条 `--mode task`；这扇输入框只在 Windows 上出现，其他系统请按后面
`packaging/` 那张表装系统级单元。**这扇密码框只在 HTTPS 或本机回环（`127.0.0.1` /
`localhost`）这类安全上下文里可见、可提交**：明文 HTTP 的局域网访问（例如
`serve --host 0.0.0.0` 未加 `--tls`）时输入框会隐藏并禁用，只能留空用 S4U，或先给
控制台加上 `--tls`；后端对非 HTTPS 非回环携带密码的注册请求返回 400。三种系统的落地载体：

| 系统 | 载体 | 说明 |
|---|---|---|
| Windows | 启动文件夹里的 `campusnet-autostart.cmd` | 优先 `pythonw.exe`，开机不弹黑窗口 |
| Linux | systemd 用户单元 | 无 systemd 时退化为 XDG autostart |
| macOS | LaunchAgent plist | `RunAtLoad`，不设 `KeepAlive` |

启动项写入用户级位置；是否允许注册取决于系统策略。上面这些实现的是**用户登录自启动**。

需要**无需登录**就跑（机器重启后停在登录界面也要完成认证，宿舍台式机远程使用就是这个
场景），用 `packaging/` 下的系统级服务文件：

| 系统 | 文件 | 安装方式 |
|---|---|---|
| Linux | `packaging/campusnet.service` | 装到 `/etc/systemd/system/`，`systemctl enable --now campusnet` |
| macOS | `packaging/com.campusnet.daemon.plist` | 装到 `/Library/LaunchDaemons/`，`launchctl load -w` |

两份文件的开头都写了逐步命令（含如何建独立账号、文件该放哪）。它们默认用非 root 账号
运行；**Linux 那份**的末尾另给了最小化的 polkit 规则——远程开关机实际执行的是
`systemctl poweroff|reboot`，非 root 会被 polkit 拦下（macOS 走的是 `shutdown` /
`osascript`，不涉及 polkit）。Linux 用户会话自启动本身不要求 linger，走系统级单元也
不需要它。

安装前会干跑一次「解释器 + 导入本体」自检，装不上时如实报失败，而不是留下一个
起不来的启动项。`status` 会区分「已写入」与「在本机是否会生效」——没有桌面会话的
XDG autostart、以及没开 systemd 的 WSL 环境，都会被明确标出来，而不是显示成「已开启」。

手机和平板访问 PC 托管的控制台，不等于手机和平板已有原生后台自连服务。
实际跨设备访问、系统重启启动及真实校园网掉线重连仍待实测。

### 手动配置

若 `discover` 没识别出来，通常只需要填两个值：

| 字段 | 说明 |
|---|---|
| 门户地址 | 浏览器打开认证页后的地址 |
| 登录方式 | 账号字段 `login_mode`：`srun` / `eportal` / `drcom` / `ruijie` / `http` / `auto` / `browser` / `manual` / `pppoe` / `dot1x`（`pppoe` / `dot1x` 见「802.1X / PPPoE」小节）；不确定就选 `auto` |
| 绑定网卡 | 可选；网卡名（支持子串）或本机 IPv4。多网卡多拨时一个账号绑一块，留空走默认路由 |

**字段名留空会自动识别**，识别错了再手工指定。

探测网址可以填**多个**，用空格、逗号或换行分隔，任一地址放行即视为在线：

```
http://www.msftconnecttest.com/connecttest.txt, http://captive.apple.com/hotspot-detect.html
```

只填一个地址时行为与以前完全一致。多写几个是为了挡住「单个检测页被 CDN 拦、
被限速或被 DNS 劫持」造成的假掉线——那种情况下程序会反复报「在线未确认」，
却既不重连也查不出原因。

#### 网络身份检查（防手机热点）

开机自连有个隐蔽的坑：手机热点也有「自动连接」。开机瞬间程序切到热点并连上，此时探测一路绿灯，程序认为「已联网、无需认证」，于是永远不去碰认证接口——你在热点上却以为自己在校园网内。

配了 `wifi_ssid` 后，每次检测会先确认连的是不是校园网，不匹配就记一条警告事件。

```bash
# 先看清当前连的是什么网（不建账号、不碰数据库）
python utils/run.py add --show-ssid
# 当前 Wi-Fi：CAMPUS

# 建号时直接带上规则
python utils/run.py add --name 宿舍 --portal http://10.0.0.1/eportal/portal/login \
  --username 20240001 --password '******' --wifi-ssid CAMPUS
```

- 多个 SSID 用逗号分隔，按「或」关系匹配；大小写不敏感，按包含匹配（`CAMPUS` 能匹配 `CAMPUS-5G`）
- 也可在 Web 控制台的「附加字段 JSON」里填 `{"wifi_ssid": "CAMPUS"}`
- **留空即关闭，一个 netsh 都不会发**，有线用户与多网卡环境零影响
- 有线连接读不到 SSID 时直接放行，不会误判成「不在校园网」
- **不匹配只告警、不阻断**。热点下认证必然失败，但失败原因该由门户来报；程序提前抛一个含糊的异常只会把真因盖掉。它解决的是「看得见病」——事后能解释为什么程序一直没登录
- **无线断线自动连回（可选）**：在「附加字段 JSON」里再加 `"wifi_auto_connect": "1"`，不在校园网 SSID 上（连了热点，或无线没连）时，会从系统已保存的 WLAN 配置里找匹配的连回去；失败也只告警。默认关闭，不开时一个 `netsh connect` 都不会发
- 手动连回：`python utils/run.py wifi` 看当前 SSID 与每块物理网卡的网关候选，`python utils/run.py wifi --connect CAMPUS` 立即按关键字连回已保存的校园网配置
- **多网络方案自动匹配**：账号附加字段 `match_ssid`（SSID 关键字，只按逗号分隔，SSID 本身可带空格）与 `match_gateway`（默认网关 CIDR 或前缀，逗号分隔）都配时按 AND 判定；网关取路由表里通向门户的那条默认路由（按绑定网卡 IPv4 / 门户路由出口定位，跳过 Clash TUN 的 `198.18.0.0/15` 虚拟网关）；`wifi_ssid` 只告警不阻断，而 `match_*` 不匹配时本轮直接跳过该账号（不探活、不登录、状态 unknown、同一网络状态一条事件），适合「教学区一个号、宿舍一个号」——热点下不会拿着宿舍号的凭据去撞别的门户

### 802.1X / PPPoE（没有门户页的校园网）

| 方式 | 入口 | 说明 |
|---|---|---|
| 有线 802.1X | `dot1x --lan 以太网 --user 学号 --password 密码`；账号 `login_mode=dot1x` + 附加字段 `dot1x_interface` | 生成 PEAP-MSCHAPv2 的 LANProfile 与 EapHostUserCredentials，依次 `netsh lan add profile` → `set eapuserdata` → `reconnect`。需要管理员权限，且有线自动配置服务在跑（`net start dot3svc`） |
| 无线 WPA2-Enterprise | `dot1x --wlan SSID --user 学号 --password 密码`；账号 `login_mode=dot1x` + `dot1x_ssid` | `netsh wlan add profile`（PEAP-MSCHAPv2；XML 里 `authentication=WPA2` + `useOneX=true`）→ 走 `wlanapi.WlanSetProfileEapXmlUserData` 写入 EAP 凭据（netsh 无此入口）→ `netsh wlan connect`。不给账号就跳过写凭据，由 Windows 首次连接时弹窗 |
| PPPoE | `pppoe --name 宽带连接 --user 学号 --password 密码`；账号 `login_mode=pppoe` + `pppoe_name` | 对系统已有「宽带连接」条目 `rasdial` 拨号 / `/disconnect` 断开；错误 691（密码错）判终态，本轮不再重试 |

附加字段（`--extra` JSON 或 `add` 的专用参数）：`dot1x_interface`（`--dot1x-interface`）、`dot1x_ssid`（`--dot1x-ssid`）、`dot1x_profile`（默认 `campusnet`）、`dot1x_domain`、`dot1x_allusers`（`"1"` 写所有用户凭据）、`pppoe_name`（`--pppoe-name`）。`login_mode=dot1x/pppoe` 的账号 `--portal` 可以留空。

### 各厂商参考

**新增一所学校不用改代码**：门户适配规则放在 `project/backend/campusnet/profiles/`，
一个厂商/学校一个 JSON（匹配特征、建议的登录模式、密码编码、表单字段候选、成功与失败标志）。
加一所学校 = 加一条数据；也可以把自己的规则放到别处，用环境变量
`CAMPUSNET_PROFILES_DIR` 指向它来覆盖内置规则。`python utils/run.py profiles`
列出全部规则，`profiles --validate` 逐条校验。**规则只允许声明式数据、不含代码**——
否则「从远端更新规则」就等于任意代码执行。

**遇到没适配的学校**：在未认证状态下跑

```
python utils/run.py portal-report --url http://<门户地址>/eportal/portal/login
```

它会导出一份**已脱敏**的门户页 fixture（删掉输入值、脚本正文、注释、URL 查询串、
学号、手机号、内网地址与长令牌），并当场打印识别结果。把这份文件贴到 issue / PR 里，
就能帮你补一条规则。已有 fixture 用 `portal-report --replay <文件>` 可以离线查看
识别结果（不联网）；`--from-file` 则用于处理你手工保存下来的 HTML。
投稿的 fixture 可以放进 `project/backend/tests/fixtures/`（里面已有示例 `drcom-sample.html`，
由 `tests/test_fixtures.py` 的 `test_replay_bundled_fixture` 固定回放）；新增 fixture 目前不会被
测试自动发现，请在 `tests/test_fixtures.py` 里补一条 `fixtures.replay()` 回放断言，识别退化时才会报红。

下表与 `python utils/run.py profiles` 列出的 13 条内置规则一一对应（文件名数字前缀即优先级）：

| 厂商（规则 id） | 登录方式 | 密码编码 | 备注 |
|---|---|---|---|
| 深澜 SRUN（`srun`） | srun | plain | 页面里没有表单，走 challenge + HMAC-MD5 + xxtea。**不需要装 Playwright**，纯 HTTP 即可；`info_prefix` / `enc` / `os` / `name` / `double_stack` / `n` / `type` 可在附加字段里按学校覆盖 |
| Dr.COM（`drcom`） | drcom | base64 | 先 `loadConfig` 取一次性 `rcn`，再 `POST /eportal/portal/login`（JSONP）；`ret_code=2`/「已经在线」算在线；取不到 `rcn` 按旧版 ePortal JSONP 登录。规则里的密码编码是 `base64`（自动模式据此把 plain 账号改成 `base64` 供 `http` 回退用），`drcom` 协议本身按明文提交 |
| 深菱 spl（`spl`） | http | plain | 路径含 `/sportal/` |
| H3C / 新网（`h3c-newstart`） | http | plain | 优先级排在 SRUN 之后：有些学校用 H3C 页面 + SRUN 后端 |
| 华为（`huawei`） | browser | base64 | 多有验证码 |
| 锐捷（`ruijie`） | ruijie | plain | 从拦截页取 `index.jsp?` 的 `queryString` → `InterFace.do?method=pageInfo` 换 RSA 公钥 → 无填充 RSA(`明文>MAC`) 提交 `method=login`；也可在附加字段直接填 `queryString`；取不到时退回 `http` |
| 斐讯 Pholus（`pholus`） | browser | base64 | 多有验证码 |
| 水木 / 自建 CAS（`cas`） | browser | plain | 需真浏览器执行 JS |
| 深信服（`sangfor`） | http | plain | AC/SSL 上网认证，登录页多在 `/ac/portal`、`/ssl/portal` 下 |
| 城市热点（`cityhotspot`） | http | plain | 登录页多在 `/hotspot` 下 |
| 通用 WLAN 认证（`wlanportal`） | http | plain | 认不出厂商但页面是标准登录表单时的兜底 |
| 通用 ePortal / 华为 AC（`eportal-acsetting`） | eportal | plain | 经典 ACSetting 接口：`POST /eportal/?c=ACSetting&a=Login`，`Msg=00` 成功；`auto`/`discover` 命中 `acsetting`/`DDDDD` 时建议 `eportal` |
| Web 认证通用（`webauth`） | browser | plain | 兜底规则：认不出厂商时的通用 Web 认证形态，最后才匹配 |

> 旧式 Dr.COM 表单门户没有同名规则：手工选 `http`、密码编码填 `base64`，隐藏域 `0MKKey` `user_ip` `user_mac` 必须带（可用 `--option` 注入）。

> 没命中任何规则的门户，只要页面上能解析出登录表单（无验证码），发现流程也会建议
> **HTTP 表单登录**直接提交；只有出现验证码才升级到浏览器登录。外壳页（frameset /
> iframe / meta refresh / JS 跳转 / 302 重定向）会自动钻一层找真正的登录页。

> `srun`、`eportal`、`drcom`、`ruijie`、`auto` 与 `http` 都是纯 HTTP 实现，只有 `browser` 才需要 Playwright。
> `browser` 模式在表单未渲染 / 填写失败 / 点击失败时会把页面截图存到 `database/logs/browser-fail-*.png`，路径写进返回的 `detail`。已经填过表的分支先清空页面输入框再截（清不掉就不截），文件权限收紧到 0600，并随日志按保留天数覆写清理——截图仍可能带页面上的其它信息，不要当公开材料传。
> 门户 URL 里含 `srun_portal_pc` 的会自动识别成 `srun`。
>
> `auto` 登录：先打开门户页按适配规则与页面特征识别厂商，再按候选顺序逐个尝试
> （最多 3 个，例：`srun → http`），命中即停；凭据被拒立即停手，不会拿错密码去撞
> 后面的协议。SRUN 会顺带从门户页嗅探 `ac_id` 与 `enc`（`srun_*`），Dr.COM 在
> 取不到 `rcn` 时自动按旧版 ePortal JSONP 登录。

---

## 没有掉线环境怎么测

绝大多数人平时网络都是通的，没法触发登录流程。
仓库自带一套本地模拟门户，可完整复现掉线与重连：

**窗口一**：

```
python utils/mock_portal.py --drop
```

模拟 Dr.COM 形态：GB2312 页面、字段 `DDDDD`/`upass`、密码 Base64、
隐藏域 `0MKKey`/`user_ip`/`user_mac`。掉线时探测地址 302 跳门户，登录成功才放行。

**窗口二**：

```
python utils/run.py add --name 模拟账号 \
  --portal http://127.0.0.1:2270/eportal/portal/login \
  --probe http://127.0.0.1:2271/probe \
  --username 20240001 --password campus@2024 \
  --password-mode base64 --login-mode http

python utils/run.py check
```

反复测掉线恢复：打开 <http://127.0.0.1:2270/admin> 点「切换 放行 / 掉线」。

> **注意**：模拟门户的放行开关是全局共享的。
> 测失败路径（密码写错）时，先删掉能登录成功的账号，
> 否则前面的账号会把网络恢复放行，后面的就检测不到掉线。

完整步骤见 [doc/自测指南.md](doc/自测指南.md)。

---

## 浏览器插件

Chrome / Edge：

1. 打开 `chrome://extensions`
2. 右上角开启「开发者模式」
3. 「加载已解压的扩展程序」
4. 选目录 `project/frontend/extension`
5. 点图标 → 「设置」，填入门户地址与账号

> 插件自带的登录是**简化实现**：只支持纯 fetch 表单登录，处理不了 GBK 页面、
> SRUN 的 challenge/xxtea、CAS 单点登录。如果你本机跑着 Python 版服务，插件会
> 自动把检测交给它（探测 `http://127.0.0.1:2268/api/health`，连不上就静默回落
> 到自己那套）。想要完整的门户适配，请用 Python 版。

按需安装浏览器登录依赖（仅 `browser` 模式需要）：

```
python -m pip install playwright
python -m playwright install chromium
```

开发或运行完整测试时安装：

```
python -m pip install -r utils/requirements-dev.txt
```

插件基于 Manifest V3，用 `chrome.alarms` 周期探活。只在掉线那一刻弹一次通知（持续掉线不重复），恢复在线时不弹。

---

## 常见问题

**它到底连上了没有 / 为什么没连上**

先跑 `python utils/run.py doctor`：它逐项检查运行环境、数据库、实例锁、控制台令牌权限、
开机自启动、服务端口和探活结果，并告诉你日志文件在哪。加 `--json` 便于脚本判断，
加 `--no-probe` 可以只查本地状态、不发任何网络请求。

运行日志按天写在 `database/logs/campusnet-YYYY-MM-DD.log`，默认保留 7 天，
`serve` 的 `print` 输出、异常栈都会同时落进这份文件——机器在宿舍、人在外面时，
这就是你唯一的现场证据。

**不想记命令**

`python utils/run.py shortcut` 会在桌面生成**一个**入口「校园网自连」，双击进菜单；
程序能做的事都在里面：打开控制台、启动服务、立即检测、**添加账号（自动发现门户并引导建号）**、
查看多端访问、自检报告（含版本更新提示）、运行日志、远程关机 / 重启、
注册或卸载开机自启（需要管理员时会主动问你要不要提权）、**配置失败通知**、
安装浏览器登录依赖、刷新桌面快捷方式。输出会留在窗口里，不会一闪而过；
macOS/Linux 生成的是 `.command` / `.desktop`。

**怎么知道有没有新版本**

`python utils/run.py doctor` 在联网时会顺带对比 GitHub 上的最新 Release：有新版本会
提示去 Releases 下载；连不上就静默跳过，不会因此把自检搞成失败。
`python utils/run.py update --download .` 直接下载匹配当前平台的资产并校验 sha256
（Release 未给 digest 时先找同名 `.sha256` 旁路资产，仍没有就拒绝保存、退出码 1，不落盘未校验文件）。
`doctor` 还会检查默认路由里有没有
Clash/Mihomo 等 TUN 的 `198.18.0.0/15` 虚拟网关：有就提示把校园网网段和门户 IP
设为 DIRECT 或关掉 TUN。
Windows 上 `doctor` 另查两项系统面配置：NCSI 主动探测（注册表
`NlaSvc\Parameters\Internet` / 策略键的 `EnableActiveProbing` 被关掉或被改成非微软探测域名时告警并给出
恢复项——这类改动会让任务栏误报「无 Internet」）与关键网络服务是否被禁用（WlanSvc / RmSvc / NlaSvc /
Dhcp / Dnscache 注册表 `Start=4` 时告警并给出 `sc config … start= …` 恢复命令）。`doctor` 还有
「网卡 IPv4」检查：物理网卡拿到 169.254.x（APIPA，DHCP 没分到地址）时告警并提示 `ipconfig /renew`（Wi-Fi Direct
的「本地连接* N」与虚拟网卡会被跳过）。

**手机 / 平板怎么连上这台电脑**

跑 `python utils/run.py access`：它会列出本机地址、局域网地址、Tailscale 地址和
控制台令牌，照着填就行。手机端建议装 Tailscale（任何网络都能连），
远程桌面用 RDP 客户端或 RustDesk。

想让它主动找你，就在控制台设置页配一个**通知渠道**：连续失败达到阈值
（默认 3 次）会推一条，恢复在线再推一条，中间不会反复轰炸。渠道可选通用 Webhook、
Bark、Server酱、PushPlus、企业微信、钉钉、飞书、Telegram、ntfy、Gotify（填
`host/app_token`，支持 `http://` 自建地址）、Windows 通知（Toast：本机弹窗，不需要 key，
仅 Windows）；通用 Webhook 收到的是一份 JSON（同时带
`msgtype`/`text.content` 和顶层 `content` 字段）。通知内容含账号名与状态，不含密码。

**换了电脑 / 重装了系统，账号密码要重录吗**

不用。`cred export` 导出一份口令保护的凭据文件，在新机器上 `cred import` 恢复：
按「同名 + 同账号」覆盖，重复导入不会产生重复账号，加 `--dry-run` 可以先看它会做什么。
Windows 上密码原本走 DPAPI（绑当前用户 + 这台机器），所以**只备份
`database/campusnet.db` 是不够的**，换机后解不开。加 `--passphrase-file` 可以让
脚本或无人值守方式执行，不必交互输入口令。

同一台机器上整库备份/恢复（含 settings、事件与用量历史）用
`python utils/run.py db-backup --out campusnet-backup.db` 备份、
`python utils/run.py db-restore campusnet-backup.db` 恢复（恢复前先停服务）；
`python utils/run.py doctor` 会用 `PRAGMA quick_check` 检查数据库完整性，库损坏时
先保留同目录的 `-wal` / `-shm` 再处理。

**怎么用手机 / 平板远程开关机**

![设置页：电源控制](doc/images/console-settings.png)

「关」这半由程序负责：控制台「设置」页有**远程关机 / 远程重启**两个按钮，
手机浏览器打开控制台就能点（需先把控制台暴露给手机——同一 Wi-Fi 下用
`python utils/run.py serve --host 0.0.0.0` 并带上令牌，或两台设备都装 Tailscale）。
要在手机 / 另一台电脑上用「免登录启动」那个密码框注册计划任务，得给控制台加 `--tls`
（或回到本机 `127.0.0.1` / `localhost` 操作），明文 HTTP 的局域网访问只能留空用 S4U。
命令行等价操作：`python utils/run.py power off` / `power reboot`。

「开」这半任何软件都做不到（机器断电后没有程序在运行），三条路各有取舍：

1. **BIOS 上电自启 + 智能插座**：主板设「断电恢复 = Power On」，插座用手机 App
   断电几秒再上电，机器自己起来。注意插座自己也要有网——校园网要网页认证，
   插座认证不了，所以要用 4G 版继电器，或挂在一个已经过认证的路由器下面。
2. **WOL 魔术包**：手机装一个 WOL App，在同一网段直接唤醒（需要主板开启 WOL、
   关掉 Windows 快速启动；校园网做了客户端隔离时可能不通）。
3. **宿舍留一台常开设备**（树莓派/旧路由/NAS）：跑 `python utils/run.py power wake
   --mac AA:BB:CC:DD:EE:FF` 替你按电源键——它同二层发包，比手机跨 VLAN 靠谱。
   人在外网时，在那台设备上跑 `power relay --token <TOKEN>`，再用
   `power wake --relay http://<中继>:8787 --relay-token <TOKEN> --mac ...` 从任何地方唤醒。

连上之后怎么用：手机装 Tailscale + RDP 客户端（或 RustDesk），就能像在电脑前一样
操作。认证成功、隧道上线这条链路不需要你干预。

控制台「设置」页的**怎么远程开机**按钮会列出本机网卡 MAC（已连接的排在前面）和
可以直接复制的唤醒命令，省得你到处找 MAC。

**控制台打不开 / 启动后没反应**
端口被占。程序会在启动前检查并直接告诉你占用者：

```
[错误]   端口 2268（服务）已被占用，占用者：PID 12345（多半是上一个没关掉的实例）
        换个端口启动：python utils/run.py serve --port 2288
        或先关掉占用它的那个程序。
```

也可以让它自己找空闲端口：`python utils/run.py serve --auto-shift`

**显示 `连不上门户`**
门户地址不对，或当前不在该校园网网段。先跑 `discover` 确认。

**换了网 / 刚断开 VPN / DNS 解析不出来**
先跑 `python utils/run.py repair`：清空 DNS 缓存与 ARP 缓存；`--all` 再重取 DHCP 租约
（`ipconfig /renew`）；`--reset` 重置 Winsock 与 TCP/IP 栈（要重启电脑后才生效，会弹 UAC）。

**提示 `未匹配到明确失败标记`**
门户返回了非预期内容。可能需要浏览器模式，或该门户有额外验证。

**登录成功但探活仍失败**
门户认证成功但需要几秒生效。调大 `max_retries`，或稍后重试。

**有图片验证码**
纯 HTTP 无法处理。改用 `browser` 模式；若是扭曲图片验证码仍需人工介入，
程序会明确报错，不会假装成功。

**Linux 下中文乱码**
`export PYTHONIOENCODING=utf-8`。

**GBK 门户字段识别不出**
已内置 GB2312/GBK 解码。若仍失败，手工指定账号密码字段名。

---

## 安全说明

请认真阅读，这一点直接影响你是否适合用这个工具。

- **密码在本地混淆存储**：Windows 上优先走当前用户的 DPAPI（`v3.dpapi`，绑当前用户 +
  这台机器，见上文「换了电脑 / 重装了系统」）；其他平台或 DPAPI 不可用时，退回 HMAC 派生的
  流密码，密钥存在 `~/.campusnet_obf.key`。这能挡住明文肉眼检索，**挡不住本机 root
  或其他本机用户**。
- **浏览器插件的密码是明文存在 `chrome.storage.local` 里**。浏览器扩展的存储
  本身无法加密，共用电脑或共享浏览器配置请勿使用插件形态。
- **命令行添加账号时密码会进 shell 历史**。建议改用 Web 控制台添加，
  或在命令前加空格（`--password` 前）临时关闭该行为。
- `cred export` 产出的凭据文件受你设置的口令保护，但它等价于一份明文口令：
  迁移完请删除，不要放进网盘或聊天记录；POSIX 上程序会把文件权限收紧到 0600。
- 本工具做校园网的 **Web 门户认证**，也覆盖系统自带的 **802.1X**（有线 `netsh lan`、
  无线 WPA2-Enterprise，`login_mode=dot1x`）与 **PPPoE**（`rasdial`，`login_mode=pppoe`）；
  专有客户端协议仍需厂商软件，不做 MAC 绑定绕过。请在你有权使用的网络环境下使用。

发现安全问题请按 [SECURITY.md](SECURITY.md) 的私密流程报告（Security 页面的
Report a vulnerability，或已有的私密联系方式），不要在公开 issue 里贴真实账号、密码、
令牌、密钥、数据库、Cookie 或含敏感内容的抓包。

---

## 开发

> 本节命令面向 `git clone` 下来的仓库：测试目录（`project/backend/tests`、`detection`、
> `audit`）与 `pyproject.toml` 只随仓库提供。Release 页的源码 zip 不含它们（测试目录在
> 打包时被删、`pyproject.toml` 也不入包），解压后照抄下面的 pytest 命令会报
> `file or directory not found`；要跑测试请 clone 仓库。

```
# 全部测试
python -m pip install -r utils/requirements-dev.txt
python -m pytest project/backend/tests detection audit -q

# 扩展测试（改了 background.js 后必跑，MV3 无法在 Node 直接跑）
node project/frontend/extension/test-background.js
```

`pyproject.toml`（同样只在仓库里）的 `testpaths` 已把裸 `python -m pytest -q` 限定到
`project/backend/tests`、`detection`、`audit`，与上面显式写目录的命令等价；显式写出来
更醒目。`detection` 与 `audit` 是仓库里的另外两个测试目录，漏掉它们会少跑工装用例
（与 CI 一致）。

合并前，把「用户能感知到的变化」补进 [CHANGELOG.md](CHANGELOG.md) 顶部的「未发布」一节
（新版本打 tag 前先记在那里，打 tag 时再整体挪到新版本号的 `## [x.y.z]` 段下）。
提交与 PR 的约定见 [CONTRIBUTING.md](CONTRIBUTING.md)。

### 架构

```
utils/
  run.py            启动入口（内部处理 sys.path，规避中文路径问题）
  mock_portal.py    本地模拟校园网
project/backend/campusnet/
  paths.py          路径与端口常量
  charset.py        GBK/GB2312 字符集嗅探
  crypto.py         密码编码与本地混淆
  storage.py        SQLite 存储
  probe.py          探活判定
  portal.py         表单解析 + HTTP/浏览器/SRUN/Dr.COM/锐捷登录
  stealth.py        浏览器指纹、请求头一致性、节奏抖动、日志脱敏与文件擦除
  drcom.py          Dr.COM 新版 ePortal（rcn 令牌 + JSONP 登录）
  ruijie.py         锐捷 ePortal（queryString + 公钥 RSA + InterFace.do）
  monitor.py        周期调度与实时进度
  discovery.py      厂商无关的门户自动发现
  server.py         HTTP API + 静态托管
  lockfile.py       单实例互斥
  bootstart.py      开机自启动（Windows/Linux/macOS 三平台载体）
  logging_setup.py  运行日志（按天落盘 + 保留策略 + print 双写）
  doctor.py         一键自检（含 TUN 干扰检查）
  capture.py        cURL 抓包解析与回放模板
  updater.py        Release 检查、按平台下载资产与 sha256 校验
  netwatch.py       Windows 接口变化监听（NotifyIpInterfaceChange）
  bundle.py         故障排查包（脱敏 zip）
  quality.py        网络质量采样与打分（延迟 / 抖动 / 丢包 / DNS / 门户）
  speedup.py        网速体检、系统调优（可逆）与多线程测速
  cli/              命令行入口（account / net / power / service / system 分主题存放）
project/frontend/
  index.html        Web 控制台
  extension/        浏览器插件（MV3）
```

### 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `CAMPUSNET_API_PORT` | 2268 | 服务端口 |
| `CAMPUSNET_DB` | `database/campusnet.db` | 数据库路径 |
| `CAMPUSNET_HOME` | 系统用户数据目录 | 数据根目录（数据库、日志、令牌）；**仅冻结版（单文件程序）生效**，源码运行请用 `CAMPUSNET_DB`。加密密钥不在这个目录：默认固定在 `~/.campusnet_obf.key`，可用 `CAMPUSNET_KEY_FILE` 覆盖 |
| `CAMPUSNET_OBF_KEY` | 自动生成 | 密码混淆密钥 |
| `CAMPUSNET_TRUST_PROXY` | 关 | 服务前面放了反向代理时才设 `1`（见 [SECURITY.md](SECURITY.md)） |
| `CAMPUSNET_STEALTH_PROFILE` | `chrome` | 浏览器指纹档位：`chrome` / `edge` / `firefox` / `random` |
| `CAMPUSNET_STEALTH_JITTER` | `0.15` | 监控节奏抖动比例（0–0.5） |
| `CAMPUSNET_STEALTH_REDACT` | `1` | 日志/事件脱敏开关 |
| `CAMPUSNET_STEALTH_MASK_NETWORK` | `0` | 日志里是否连同 IPv4 / MAC 一起打码 |
| `PYTHONIOENCODING` | — | Linux 下建议设为 `utf-8` |

### 控制台 API

网页控制台与浏览器扩展走同一套 HTTP 接口；命令行（`utils/run.py`）直接调用同一套后端
模块，不经过 HTTP。接口有**版本化路径**
`/api/v1/...`（不带 v1 的旧路径仍然可用，老客户端不受影响）：

```
python utils/run.py openapi --out doc/openapi.json   # 输出 OpenAPI 3.1 契约
```

契约由真实路由表生成，并有测试锁住两边一致——加了路由却忘了更新契约、或者契约里
写了不存在的路径，都会直接报红。要写移动端或第三方客户端时，照这份契约即可。

---

## License

[MIT](LICENSE)
