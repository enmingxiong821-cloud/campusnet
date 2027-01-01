# 隐身层检测工装（detection）

把 `campusnet` 的隐身/反检测行为拆成 6 个阶段，每个阶段给出 **ATT&CK 映射 + 检测笔记 + 可执行签名 + 正反例夹具**。
规则有两种载体：主机/日志侧用 Sigma（`rules/`），网络侧用归一化 HTTP 签名 + Suricata 规则（`network/`）。
报告正文见 `doc/威胁情报-隐身层技术拆解与检测特征.md`。

## 快速验证

```bash
python detection/verify_signatures.py          # 21 条 Sigma × 139 条事件夹具
python detection/network/verify_network.py     # 10 条 HTTP 签名 × 44 条请求 + 6 条 beacon + 9 条 TLS（含 2 条黄金向量）
python -m pytest detection -q                  # 64 条自测
```

预期输出：两个脚本退出码均为 0，末尾打印「全部通过 / 夹具比对：全部匹配」；pytest 64 passed。
脚本退出码：0 通过；1 夹具比对/覆盖失败；2 输入或规则有问题（规则目录/夹具缺失、坏 JSON 或非对象夹具行、规则结构校验失败）。

依赖：`PyYAML`（仅规则解析用）。`tshark` 可选，用于从真实抓包提取 JA3/HTTP 字段。

## 目录

| 路径 | 内容 |
|---|---|
| `sigma_lite.py` | Sigma 子集评估器（logsource、字段修饰符、布尔条件、`count() by` 聚合；`|endswith` 支持 `*`/`?` 通配；`validate_rule` 校验 condition 类型/布尔语法并拒绝常量数字） |
| `verify_signatures.py` | 规则结构校验 + 夹具逐条比对 + 覆盖检查（每条规则至少 1 正例、1 同 logsource 负例） |
| `rules/DET-S*.yml` | 21 条 Sigma 规则（Windows 主机侧 + Linux/macOS 自启载体 S1-05/S1-06） |
| `fixtures/events.jsonl` | 139 条事件夹具，`expect` 是期望命中的规则 ID 集合（精确相等） |
| `network/signatures.json` | 10 条归一化 HTTP 签名（NET-*） |
| `network/http_fixtures.jsonl` | 44 条请求夹具（与 `fixtures/events.jsonl` 的 web 事件同源） |
| `network/beacon_fixtures.jsonl` | 6 组时间戳，验证轮询节律 CV 判定 |
| `network/tls_fixtures.jsonl` | 9 条 TLS 夹具：2 条黄金向量（固定 ClientHello 十六进制 → 期望 JA3 string/hash/SNI）+ 7 条分类夹具（哈希字面量，不随运行时指纹变化） |
| `network/ja3.py` | 纯标准库 ClientHello 解析 + JA3 计算 + 来源分类（Python 基线列表 + 浏览器基线） |
| `network/verify_network.py` | HTTP / beacon / TLS 三组回放；HTTP `match` 键白名单 + 值类型校验（未知键、空 match、非字符串数组、坏 `path_re` 直接报错）；`path_suffix` 大小写敏感（与 `portal.rules` 的 content/pcre 一致），`host_suffix` 忽略大小写；`python_baseline.json` 与浏览器基线（chrome/edge/firefox 必须为字符串数组、`_fixture_only` 必须为布尔）一起严格加载 |
| `network/portal.rules` | 与 NET-* 对应的 Suricata 告警规则（sid 9002001–9003009） |
| `network/browser_baseline.json` | 浏览器 JA3 基线（本机真实抓包，`_fixture_only: false`）；只用于 `browser` 标签，浏览器大版本升级后需重抓 |
| `network/python_baseline.json` | 实测的 Python/OpenSSL JA3 列表（Python 3.13/OpenSSL 3.0 与 3.11/3.12/OpenSSL 3.5 实测）；用于 `python-ssl` 标签，换大版本后追加 |
| `test_detection.py` | 工装自测（边界、负对照、聚合阈值、JA3 解析） |

## 规则清单

| 阶段 | Sigma | 级别 | ATT&CK | 检测点 |
|---|---|---|---|---|
| S1 自启 | DET-S1-01 | high | T1053.005 | 安全日志 4698/4699，TaskName 含 campusnet |
| S1 自启 | DET-S1-02 | medium | T1053.005, T1059.001 | PowerShell/pwsh `New-ScheduledTaskTrigger -AtStartup` + `Register-ScheduledTask`；或 `schtasks /Create /SC ONSTART` |
| S1 自启 | DET-S1-03 | medium | T1547.001 | 启动文件夹写入 `campusnet-autostart.cmd`（python/powershell/pwsh/冻结 exe 写入） |
| S1 自启 | DET-S1-04 | low | T1053.005 | `schtasks /Query /TN campusnet`，父进程 python/冻结 exe |
| S1 自启 | DET-S1-05 | medium | T1543.002, T1547.013 | Linux：python/冻结程序（含 `campusnet-<版本>-linux-x64/arm64` 发行二进制）写 `campusnet.service`（systemd 用户/系统单元）或 `campusnet.desktop`（XDG autostart） |
| S1 自启 | DET-S1-06 | medium | T1543.001 | macOS：python/冻结程序（含 `campusnet-<版本>-macos-arm64` 发行二进制）写 `com.campusnet.autostart.plist`（LaunchAgent）或 `com.campusnet.daemon.plist`（LaunchDaemon） |
| S2 探测 | DET-S2-01 | low | T1016, T1071.004 | python/冻结 exe 查询默认探针（msftconnecttest / gstatic 204）及 captive.apple.com 等常见探测域名 |
| S2 探测 | DET-S2-02 | medium | T1071.001 | 探测域名 + 浏览器 UA + `Accept-Encoding: gzip, deflate`（缺 `br`） |
| S2 探测 | DET-S2-03 | low | T1071.001, T1016 | 10 分钟内同 (host, src_ip) 请求 >20 次 |
| S3 认证 | DET-S3-01 | medium | T1071.001 | Dr.COM：`loadConfig` → `portal/login`（callback=dr1003, login_method=1, rcn=） |
| S3 认证 | DET-S3-02 | medium | T1071.001 | SRUN：`get_challenge` / `srun_portal`（action=login, n=200, type=1） |
| S3 认证 | DET-S3-03 | medium | T1071.001 | 锐捷：`InterFace.do?method=pageInfo` / `method=login` + `passwordEncrypt=true`（仅 pageInfo 返回 RSA 公钥的加密分支） |
| S3 认证 | DET-S3-05 | low | T1071.001 | 锐捷：`InterFace.do?method=login` + `passwordEncrypt=false` + `queryString=`（pageInfo 无 RSA 公钥时的明文分支） |
| S3 认证 | DET-S3-04 | high | T1071.001 | 认证接口 + 浏览器 UA + `Accept-Encoding: gzip, deflate`（缺 `br`） |
| S3 认证 | DET-S3-06 | medium | T1071.001 | 华为 AC / 旧 Dr.COM：POST `/eportal/?c=ACSetting&a=Login` + 表单 `DDDDD=` |
| S4 保活 | DET-S4-01 | low | T1071.001 | python/冻结 exe 10 分钟对同 DestinationIp 建连 >15 次（80/443） |
| S5 痕迹 | DET-S5-01 | low | T1070.004 | python/冻结 exe 删除 `\Temp\` 下文件，或删除 `*-fail-*.png`（过期浏览器失败截图，任意目录；Sysmon 23/26） |
| S5 痕迹 | DET-S5-02 | medium | T1112 | python/reg.exe/冻结 exe 写 HiberbootEnabled / fDenyTSConnections / NetworkThrottlingIndex / NonBestEffortLimit（powerprep 走 reg add，Sysmon 13 的 Image 是 reg.exe） |
| S5 痕迹 | DET-S5-03 | low | T1552.001 | 导出 `campusnet-credentials.json`（python/冻结 exe） |
| S6 传输 | DET-S6-01 | high | T1071.001 | UA 声称浏览器但 TLS 指纹分类为 `python-ssl` |
| S6 传输 | DET-S6-02 | medium | T1071.001 | Playwright（python → driver node.exe）拉起 chrome.exe/msedge.exe/headless_shell.exe 且命令行含 `--remote-debugging-pipe` |

> 主机侧规则的 `Image`/`ParentImage` 同时覆盖源码运行（`python.exe`/`pythonw.exe`）与 PyInstaller 单文件发行：`campusnet.exe` 与 `campusnet-<版本>-windows-x64.exe`（规则以 `\campusnet.exe` + `\campusnet-*.exe` 匹配，`sigma_lite` 的 `|endswith` 支持 `*` 通配，夹具含冻结 exe 正例与近似名负例）。
>
> **平台覆盖（审查 detection-audit-8 / detection-audit-1）**：自启载体在 Linux（systemd 用户/系统单元 `campusnet.service`、XDG `campusnet.desktop`）与 macOS（LaunchAgent `com.campusnet.autostart.plist`、LaunchDaemon `com.campusnet.daemon.plist`）各有规则 `DET-S1-05`/`DET-S1-06` 与夹具，`Image` 按目录边界覆盖 `/python`/`/python3`/`/python3.*` 与冻结程序 `/campusnet`、`/campusnet-*`（含发行版单文件二进制 `campusnet-<版本>-linux-x64` / `-linux-arm64` / `-macos-arm64`；`notcampusnet` 等近似名不命中）；`logsource.product` 分别为 `linux` / `macos`。其余主机侧主机日志规则（S1-01/02/03/04、S2-01、S4-01、S5-01/02/03、S6-02）的 `logsource.product` 仍为 `windows`（事件 ID、注册表、Sysmon 分类等字段仅 Windows 有）——非 Windows 平台的对应 Telemetry 需按各自审计框架（auditd/OpenBSM/EndpointSecurity）另做字段映射，属已知覆盖缺口。

网络侧另有：

| 签名 | 类型 | 判定 |
|---|---|---|
| NET-S2-01 | HTTP | 探测域名 + 浏览器 UA + `gzip, deflate`（缺 br） |
| NET-S3-01 / 02 / 03 / 05 | HTTP | 三类门户登录序列（与 DET-S3-01/02/03/05 同构；NET-S3-05 是锐捷明文分支） |
| NET-S3-04 | HTTP | 认证接口 + 浏览器 UA + `gzip, deflate`（缺 br） |
| NET-S3-06 | HTTP | ACSetting 登录（与 DET-S3-06 同构；sid 9003009） |
| BEACON | 时间序列 | n≥8、中位间隔 2–1800s、间隔 CV < 0.35 → 周期轮询 |
| TLS-CLASS | JA3 | `ja3 ∈ python_baseline.json ∪ {当前解释器 python_ja3()}` → `python-ssl`；命中 `browser_baseline.json` → `browser`；否则 `unknown` |

## 字段约定

夹具里的 `logsource` 与 `fields` 是归一化后的最小字段集。落到真实数据源时的映射：

| 夹具 logsource | 来源 | 关键字段 |
|---|---|---|
| `windows/security` | Security.evtx | 4698/4699：`TaskName`、`TaskContent` |
| `windows/process_creation` | Sysmon 1 / Security 4688 | `Image`、`ParentImage`、`CommandLine`、`User` |
| `windows/file_event` | Sysmon 11/23/26 | `TargetFilename`、`Image` |
| `windows/registry_set` | Sysmon 13 | `TargetObject`、`Details` |
| `windows/dns_query` | Sysmon 22 | `QueryName`、`Image` |
| `windows/network_connection` | Sysmon 3 | `DestinationIp`、`DestinationPort`、`Image` |
| `category: web, product: proxy` | Zeek `http.log` / Squid / 自建代理 | `method`、`host`、`path`、`query`、`body`、`user_agent`、`accept_encoding`、`src_ip` |
| `product: zeek, service: tls` | Zeek `ssl.log` + 分类器 | `user_agent`（从同流 HTTP 关联）、`tls_client`（`ja3.py classify` 输出） |

真实抓包提取命令：

```bash
# HTTP 归一化字段
tshark -r cap.pcap -Y "http.request" -T fields \
  -e frame.time_epoch -e ip.src -e http.request.method -e http.host \
  -e http.request.uri -e http.user_agent -e http.accept_encoding

# TLS ClientHello 的 JA3 / JA4
tshark -r cap.pcap -Y "tls.handshake.type==1" -T fields \
  -e ip.src -e tcp.srcport -e tls.handshake.extensions_server_name \
  -e tls.handshake.ja3 -e tls.handshake.ja4
```

## 部署

- Sigma：`rules/*.yml` 可直接进 `sigma convert` 支持的 SIEM 后端；`timeframe` 按 Sigma 规范写在 `detection:` 段内（与 `condition` 同级，审查 detection-audit-2；写在规则顶层后端不会采用），在 `DET-S2-03` / `DET-S4-01` 上生效于后端，本工装的离线回放把输入当作单一时间窗。
- Suricata：`suricata -T -S detection/network/portal.rules` 做语法自检，`-l /var/log/suricata -S ...` 上线；全部为告警规则。`portal.rules` 的 `http.*` 关键字由 `test_detection.py::test_portal_rules_use_only_known_suricata_http_keywords` 静态校验（Accept-Encoding 的 sticky buffer 是 `http.accept_enc`）。
- 基线（浏览器）：在同一主机、同一出口抓一次 Chrome/Edge/Firefox 的 ClientHello，把 `tls.handshake.ja3` 填进 `network/browser_baseline.json`，并把 `_fixture_only` 改为 `false`（`ja3.load_baseline` 遇到 `_fixture_only: true` 会直接报输入错误，不会把夹具基线当真基线用于告警）。**版本失效策略**：浏览器大版本升级会使旧指纹旋转，表现为 `tls_fixtures.jsonl` 的 `browser` 分类夹具失败；此时重抓三档并把新哈希同步进 `tls_fixtures.jsonl` 的字面量（夹具不复用运行时基线值，防止自证循环）。
- 基线（Python/OpenSSL）：在目标环境执行 `python detection/network/ja3.py` 取实际哈希，追加到 `network/python_baseline.json` 的 `python` 列表；分类器默认并入当前解释器指纹，但异机部署（Zeek/传感器，Python/OpenSSL 版本可能不同）靠这份列表避免 `python-ssl` 漏报。该文件缺失/坏 JSON/顶层非对象/`_fixture_only: true` 与 `browser_baseline.json` 一样按输入错误退出 2（`verify_network.py` 同时加载两份基线），仅列表为空时按覆盖失败退出 1（审查 detection-audit-7）。黄金向量同时把固定 ClientHello 十六进制解析成写死的 JA3 string/hash，JA3 组装逻辑漂移会直接红。`ja3.py` 的空字段编码为 `""`，与标准 JA3 及 tshark/Zeek 输出一致（审查 P3-94），两边的基线可以互相核对。

## 调优原则

1. 低级别规则（low）只进关联，不单独告警；中级别（medium）看单条 + 上下文；high 可直接派单。
2. 浏览器 UA + `Accept-Encoding: gzip, deflate`（缺真实浏览器必带的 `br`/`zstd`）是最稳的一层：`stealth.headers()` 显式补了 `gzip, deflate`（标准库只解得开这两种），与真实浏览器永远带 `br` 不一致；`test_detection.py::test_current_stealth_headers_hit_http_rules` 用 `stealth.headers()` 的真实输出过一遍规则与签名；`test_real_request_constructors_hit_rules_and_signatures` 进一步驱动 probe/drcom/ruijie/srun 的真实请求构造器（假 opener 捕获实际发出的 method/url/headers）回放规则与签名，`test_portal_rules_content_matches_signatures` 双向核对 portal.rules 的关键字/编码条件与 signatures.json，防再次漂移。
3. 轮询 CV 阈值 0.35 对 ±15% 均匀抖动（CV≈0.087）和 ±30%（CV≈0.173）都成立；固定间隔 CV=0 也会命中。
4. `DET-S5-01`（wipe_file）对应当前真实存在的两条覆写删除调用点：802.1X 临时 EAP 用户数据 XML（`dot1x._run_with_temp_xml`，`%TEMP%` 下，删前零覆盖）与过期浏览器失败截图（`logging_setup._DailySink._prune_screenshots`，`database/logs/browser-fail-*.png`，删前覆写）——规则不再是「只覆盖未接线能力」，这两条轨迹可直接命中。`DET-S6-02` 已按 Playwright 的真实进程树对齐：`sync_playwright()` 由 `playwright/driver/node.exe` 拉起浏览器（python.exe → node.exe → chrome.exe/msedge.exe/headless_shell.exe），Playwright 自身带 `--remote-debugging-pipe`，规则 Image 同时匹配 chrome.exe/msedge.exe/headless_shell.exe，父进程同时匹配 python/pythonw/node；`stealth.playwright_launch_args()` 仍未接到 `portal.py` 的 `chromium.launch()`（当前用默认启动参数），属于后续加固项。
