# 更新日志

本项目遵循[语义化版本](https://semver.org/lang/zh-CN/)，
条目按 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 的方式归类。

变更条目取自提交记录。**未发布**一节是 `main` 上已有、尚未打 tag 的内容；
这里只记「用户能感知到什么变了」，实现细节看对应提交。

## [未发布]

<!-- 发版前的改动先记在这里；打 tag 时改成对应版本的 `## [x.y.z] - YYYY-MM-DD` 段。 -->

### 新增
- **`failover --advice` 生成具体分流命令**：有两条物理链路时新增 `split` 字段（`interface` / `gateway` / `if_index` /
  `add` / `delete` / `note`）与 CLI 打印「分流示例（走 <备用网卡> 备用链路，需管理员）」：
  `route -p add 203.0.113.0 mask 255.255.255.0 <备用网关> metric 5 if <ifIndex>` 与 `route -p delete 203.0.113.0`
  ——按本机实际备用链路生成，可直接复制（最长前缀优先于 metric；多网卡必须带 `if`）。
- **doctor 新增「网卡 IPv4」检查**：物理网卡拿到 169.254.x（APIPA，RFC 3927）说明 DHCP 没分到地址，WARN 并提示
  `ipconfig /renew`；虚拟网卡、回环与「本地连接* N」Wi-Fi Direct 适配器不计入。
- **doctor 新增两项 Windows 系统面检查**：`系统联网探测 (NCSI)` 读 `NlaSvc\Parameters\Internet` 与策略键的
  `EnableActiveProbing`——被关掉或探测域名被改成非微软地址时告警并给出恢复项（这类改动会让任务栏误报
  「无 Internet」）；`关键网络服务` 查 WlanSvc / RmSvc / NlaSvc / Dhcp / Dnscache 的注册表 `Start`，被禁用
  （=4）时告警并给出 `sc config … start= …` 恢复命令。
- **控制台新增「缓冲延迟」测速入口**：并发测速旁加「缓冲延迟」「含上行」两个复选框，走
  `/api/speed/test` 的 `bufferbloat` / `bloat_upload`，结果区显示空载→满载延迟增量、A–F 分级、上行明细与较差方向。
- **bufferbloat 上行方向 `--bloat-upload`**（API 传 `bloat_upload: true`，配合 `--bufferbloat`）：下载阶段后再跑
  一轮上行负载（`speedtest_upload` 灌 `__up`）并同样采样网关延迟；两个方向取延迟增量更差的一边评级（上行带宽窄
  常比下行更堵），结果另给 `download_*` / `upload_*` 明细与 `worst_direction`；上传负载造不出来时
  `upload_ok: false`、评级仍按下行。
- **双链路体检 `failover --advice`**（只读，支持 `--json`）：列出各物理出口的默认/备用角色、metric、网关与
  ifIndex，识别 Clash/Mihomo 等 TUN（198.18.0.0/15 fake-IP 网关）是否接管默认路由，并给出「Windows 不做
  跨网卡带宽聚合，双连默认只提供冗余；要分担需按目的地址加静态路由或改用多路径隧道」的结论与注意点。
  配套把网卡自己的 DNS 服务器带进 `Adapter.dns`（PowerShell `Get-DnsClientServerAddress`）。

### 修复
- **`egress` 出口体检识别代理 TUN**：`local_ipv4` 落在 198.18.0.0/15（Clash/Mihomo TUN 的 fake 地址）时改报
  物理网卡 IP（`access.lan_ip()`），结果加 `tun: true` / `tun_local_ipv4`，note 与 CLI 行说明「公网 IP / STUN
  映射反映的是代理出口的 NAT，不是校园网直连出口」（RFC 5780：STUN 只能测到路径最外层 NAT 的可观测行为）。
- **CAPPORT 解析补 `bytes-remaining`**：RFC 8908 §3 的字节限额会话字段（与 `seconds-remaining` 同语义）进
  `CapportResult.bytes_remaining`，`--json` 输出同步带 `bytes_remaining`。
- **默认网关跳过代理 TUN 网关**：`quality.default_gateway()` 解析 ipconfig 分块，跳过虚拟网卡（Clash/Mihomo TUN、
  Hyper-V 等）与 198.18.0.0/15 的网关，取物理网卡的默认网关——此前 TUN 排在最前时把 198.18.0.2 当默认网关，
  质量采样的网关延迟/丢包与 bufferbloat 都在 ping 本机 TUN 端点（永远 0.5ms、A 级）；`diagnose` 的 `tun_gateway`
  相应改记 fake 的 ip。
- **门户侧退避加 ±20% 抖动**：`portal_backoff_delay()` 在指数退避上叠加 ±20% 随机化（仍 300 秒封顶），
  多账号/多实例不会同拍重试，也不再是固定节奏。
- **绑定/分网卡/绑源上传测速兼容代理 TUN（fake-IP）**：`speedtest --bind`、`--per-interface` 与
  `--upload --bind` 在 Clash/Mihomo TUN 接管默认路由时不再「各网卡都没跑出数据」——绑定连接改为先看系统
  解析结果，只拿到 198.18.0.0/15 的 fake-IP 就改问该网卡自己的 DNS 服务器（绑源地址 UDP 直查真实 A 记录），
  Windows 上再补 `IP_UNICAST_IF` 把出接口钉在源地址所在网卡；网卡枚举（PowerShell）预热到测速计时窗口之外。
  多候选并发没跑出数据时，对没被流覆盖到的候选逐个整组流重试（`--bind x --streams 1` 不至于只撞首个死源）。
- **`failover --status --probe` 兼容代理 TUN 的 fake-IP**：系统解析只拿到 198.18.0.0/15（如
  www.baidu.com → 198.18.0.7）时，改用该网卡自己的 DNS 服务器（绑定网卡源 IP 直接发 UDP A 查询）拿真实
  地址再按源 IP 探测，不再把两块物理网卡都误判成 FAIL。
- **`diagnose` 识别 TUN 接管**：默认路由被 fake-IP TUN 接管时，evidence 里的 `gateway`/`local_ip` 改报
  metric 最小的物理出口，TUN 网关另记 `tun_gateway`，不再把 198.18.0.1 当本机 IP。
- **SRUN 登录的 `ip` 参数拒绝 TUN fake-IP 与不可用地址**：`_guess_ip_by_route` 与门户页 CONFIG.ip 给出
  198.18.0.0/15、环回、链路本地或 0.0.0.0 时不再采用（TUN 接管或开机无网时不再把假地址当 `ip` 提交），
  回退正常猜测或「无法确定本机 IPv4」。
- **开机没拿到 IPv4 时不再空耗每日登录尝试**：登录返回本机侧错误「无法确定本机 IPv4」时本轮立刻收手、
  不计入每日登录尝试（此前一次开机故障实测烧掉 54/60 预算并刷了 54 条「第 N 次登录」），等网卡就绪后自动重试。
- **门户侧临时失败指数退避**：SRUN `E2901 ldap_first_entry` 这类非凭据错误连续失败时按 15→30→60→120→240→300
  秒退避，退避期内只探活不登录；登录成功或探活放行清零（`--force-login` / 清冷却照常立即重试）。

### 修复（v2.23.0 全量审查 review10：P2 4 条 + P3 31 条）
- **P2 4 条**：browser_login 表单 action 落点校验按浏览器真实解析（document.baseURI / 控件 formAction）——
  `<base href>` 或外置 `button[formaction]` 不再能把已存账号密码提交到异主机；serve() 启动阶段抛异常时
  清理块补 manager.stop()（monitor 线程不再在实例锁释放后继续运行）；storage._open_readonly 对运行中
  WAL 库改走 SQLite 只读连接（doctor integrity_check 与 db-backup 并发不再随机失败）；扩展 classify 的
  「非凭据失败」词表对齐后端完整短语表（旧式登录页「验证码：」标签不再整页否决 alert 里的「密码错误」）。
- **P3 31 条**：doctor._update_check 改走只认 http(s) 重定向的 opener（302→ftp 不再被跟随）；notify_url
  密文解不开时按空 URL 处理、存量坏密文不再卡死其它设置保存；browser_login 密码框改为单选择器 + 回退
  （逗号选择器列表不再把密码填进错框）、LoginForm.classify 排除 hidden、`javascript:` 伪协议 action 放行；
  serve() 关闭先等请求线程收尾再释放实例锁；speedup 跨进程锁与 usage 同形（不再凭单次 exists 降级，
  path 存在继续等）；storage-config 回归（existing_accounts / bundle 复用 _open_readonly、cred import
  --dry-run 计数与真实导入一致）；CLI 数值参数越界退 2、参数校验前移到 Store() 之前、console IPv6 host
  加方括号；API 不存在路径 404/405 区分、monitor/start 显式 null 不改库、logout pause_seconds 越界 400；
  设置页保存后刷新「清除已保存的 Key/URL」按钮与 placeholder；3.10+ 解释器探测（start.sh / service /
  plist）、pre-commit scan 全仓、入库红线清单与 CI 闸门对齐、review9 明细 updated 日期；sigma_lite 非字符串
  selection 键、audit redact.extra 校验与 evidence 状态白名单、portal.rules query 限定首个 ? 之后且 method
  带 nocase、NET-S3-06 家族覆盖；测试补覆盖与去源码文本过拟合等。

## [2.23.0] - 2027-01-01

### 修复（v2.22.0 全量审查 review9：P1 1 条 + P2 5 条 + P3 27 条）
- **P1 1 条**：http_login 落点校验收紧为与 browser_login 同口径——http→https 只在默认端口升降
  （http:80↔https:443）时放行，同主机换非默认端口不再把已存学号与密码提交给另一服务。
- **P2 5 条**：browser_login 填表前/提交前校验表单 action 落点（异主机/异端口不提交）；classify_response
  的可见文案否决词收窄为完整结论短语（「验证码」标签 + alert('密码错误') 仍判终态）；通知渠道切换不再
  清空已填的 Webhook 地址；扩展 classify 同步原文终态回退的上下文限制；updater 恢复环境代理
  （HTTP(S)_PROXY）且仍只跟随 http(s) 重定向。
- **P3 27 条**：notify_url 同 notify_key 一致封装落库/不回显、notify_key 前缀嗅探修正；speedtest 的
  upload 分支不用 speedtest_url、CLI 多开关顺序对齐 API；settings 按生效渠道校验 notify_url；
  usage/sample timeout 严格数值；failover/switch 缺 adapter 400；Host 头 400 改 JSON；logout --pause
  越界报错；usage summary 透出 truncated/note；设置页「清除已保存的 Key/URL」按钮；restoreFailover
  接口索引映射网卡名；probeOnce URL 规范化；updater 下载 POSIX 可执行位；CI grep -- 修死规则、红线清单
  对齐；sigma_lite 非字符串 selection 键、文档 HTTP 计数、wifi/capport 覆盖率与测试稳定性等。

## [2.22.0] - 2027-01-01

### 修复（v2.21.0 全量审查 review8：P1 1 条 + P2 8 条 + P3 63 条）
- **P1 1 条**：http_login 表单提交前校验门户落点与表单 action 主机——跨主机 302 / iframe / form action
  不再把已存账号密码 POST 给异主机（同主机 http→https 自签与同端点照常放行）。
- **P2 8 条**：browser_login 在等待表单后、填写前、点击提交前重新校验落地端点（JS/meta 二次跳转的
  异主机页不再被填密码），同主机换端口按别的服务拒绝；urllib 默认 opener 收紧为只跟随 http/https
  重定向（ddns / speedup / notify / egress / powerprep / updater 不再被 ftp:// 302 带偏）；classify_response
  原文终态回退加限制（脚本 error map 里的「密码错误」不再把非空壳页误判终态、进 600 秒冷却）；probe
  跟随 302 到 https 自签时以 insecure 重探一次；扩展 probeOnce 只在真的发生重定向后按 URL 判门户；
  移动端配对码输入框改文本键盘（Crockford base32 含字母）；单文件冻结版在 Linux/macOS 首次
  `bootstart install` 先建数据目录（WorkingDirectory 不再指向不存在的目录）。
- **P3 63 条**：http_login 嵌套页 TLS 自签重试、logout 通用注销 http→https 自签重试、探活 302 detail
  查询串截断、监控进度/注销 URL 脱敏、capport / wifi 停止响应、用量告警首次字段、storage 旧库
  (user_version=0) 备份恢复、settings 响应不再泄漏 ddns_config / notify_key（notify_key 落库封装）、
  CLI 参数与类型收紧（--history / --switch / serve --host、POST 字段）、OpenAPI 补 408/431 与 401 语义、
  前端可访问性/布局/状态口径、扩展 classify 终局规则与告警去重、移动端唤醒按钮禁用、bootstart 载体
  判定与 start 脚本 PYTHONPATH、pre-commit 候选与 --staged 扫描、.gitignore *.pem 与失败截图、
  DET-S3-06 eportal ACSetting 规则与 audit 脱敏修正、文档计数/存档时间、测试稳定性与覆盖率等。

### 文档
- README 与 CHANGELOG 补记 v2.19.0 已新增的 `db-backup` / `db-restore` 整库备份/恢复
  命令（含 `doctor` 的 `PRAGMA quick_check` 完整性检查），换机 FAQ 补齐入口说明。

## [2.21.0] - 2026-12-31

### 修复（v2.20.0 全量审查 review7：P2 18 条 + P3 90 条）
- **P2 18 条**：browser_login 落点校验只比主机名（同主机 http→https 与 CAS/SSO 跳转不再被误判中止）；
  classify_response 的凭据失败标记回到原文匹配（script-only「密码错误」重新判终态、进 600 秒冷却）；
  probe 不再把含 portal/login/auth 的自定义探针地址判成门户；capture_login 回放保留 JSON 数字/布尔
  类型；speedtest_auto 不再改写调用方 stop（bufferbloat 回退全部候选源）；tune DNS 接管标记只在
  tune 锁内 DNS 全部成功后写（server/CLI 不再锁外补写，restore 不再误发 source=dhcp）；门户会话探活
  失败告警去重（不再 5 秒轮询刷事件表）；冷却+失败混排按 retry_interval 重试；用量样本夹着离线(NULL)
  不再丢跨阈值告警；backup_database 改临时文件 + os.replace（坏源库不再清掉旧好备份）；notify URL 按
  http(s) 校验（CLI 退 2 / 菜单不保存 / API 400）；窄屏表格横向滚动规则移出 ≤640px 媒体查询；
  扩展 classify 按可见文本判失败并保留凭据冷却、探活授权双 scheme、事件去重键去倒计时；本地 HTTP
  测试放大壁钟余量（全量套件不再随机红）；audit C5-01 允许无 portal_state/login 的健康在线账号
  PASS；DET-S2-03/DET-S4-01 的 timeframe 移进 detection 块（Sigma 后端生效）。
- **P3 90 条**：回归/残留修复（browser_login 落点、classify_response 可见文本、扩展 classify 顺序、
  PATCH/TRACE 非 /api 回 405、CLI 宽捕获收窄、stop 接线、_detail_url userinfo）、CLI 参数校验与 JSON
  契约、前端交互、扩展与移动端、存储权限/日志/凭据、bootstart/updater/shortcuts、检测规则与审计
  工具、workflow/文档/测试质量等。

## [2.20.0] - 2026-12-30

### 修复（v2.19.0 全量审查 review6：P1 1 条 + P2 20 条 + P3 101 条）
- **P1 1 条**：`_endpoint_of` 与账号校验拒绝反斜杠/控制字符的门户地址（Python urlsplit 与 Chromium 对
  authority 的解析分歧不再能绕过「换门户主机要重填密码」门禁，抓包模板 userinfo 占位符仍可用）；
  browser 登录 goto 后核对落地 host:port，不一致即中止不填表。
- **P2 20 条**：脱敏（SENSITIVE_VALUE_PATTERN 转义、URL userinfo、capture 回显）、协议（协议 opener
  重定向白名单、https 自签门户、表单识别、session_state 传 account、probe gzip 截断）、监控（tune DNS
  备份记录、质量采样 loss_pct、凭据冷却期事件刷屏）、存储（restore 校验业务表、密钥文件读不出不再改名
  换钥）、扩展（探活对齐后端、自带登录凭据冷却）、检测/审计（原子写 .tmp 漏报、C5-01 事件窗口、
  Redactor 用户名）、classify_response 回归。
- **P3 101 条**：CLI 参数/JSON 契约、前端交互、扩展与移动端、检测规则与审计工具、文档与测试质量等。

## [2.19.0] - 2026-12-30

### 修复（v2.18.0 全量审查 review5：P2 19 条 + P3 102 条）
- **P2 19 条**：100-continue 写入不再抢跑响应写时限；discover 一键建号命令按 cmd/PowerShell 分开转义；
  SENSITIVE_KV_RE 未闭合引号截断不再漏 token；probe 重定向只放行 http(s)；capture Referer 去查询串；
  classify_response 规则成功/失败标记按可见文本判定；_form_has_pass 认手动字段名；https 自签重定向
  不校验证书；存量超大设置值不再让 prune_* 抛 OverflowError；CAMPUSNET_KEY_FILE 指向目录不误改名；
  非 UTF-8 规则 JSON 不再让 import 崩；配对 401 不再锁死 #pair= 补试；移动端广播地址按真实掩码、
  中转 _call 关闭 followRedirects；bootstart.verify 的 Linux 用户级单元查 is-enabled/is-active；
  macOS LaunchDaemon 补 HOME/CAMPUSNET_KEY_FILE；APK 命名与 release concurrency run_attempt 防呆；
  DET-S1-05/06 的 Image 覆盖带版本文件名。
- **P3 102 条**：CLI 参数与 JSON 契约、前端/扩展交互、monitor 并发与停止响应、storage 权限与裁剪、
  bundle/portal/dot1x 脱敏与临时文件覆写、egress/doctor/ports 边界校验、检测规则与文档守卫等
  （含 2 条复核存疑项：bundle 孤儿事件前缀按 account_id 限域打码、usage --save 撞 busy 提示稍后重试）。

## [2.18.0] - 2026-12-29

### 修复（v2.17.0 全量审查 review4：P1 1 条 + P2 17 条 + P3 112 条）
- **发布源码包（P1）**：zip 恢复 `database/` 目录层级，解压后首次运行 `doctor` / `serve` 不再报
  `database/schema.sql` FileNotFoundError。
- **P2 17 条**：服务端响应写时限与请求头上限；portal 相对多段 Location 与 file:// 拦截、登录表单
  识别、gzip 解压、自签 https 探活；install.ps1 候选探测、bootstart 开机自启判定、WakeOnMagicPacket
  判定；脱敏词表并集、通知文本脱敏、bundle/doctor 路径脱敏；计划任务密码框仅 HTTPS / 回环可见；
  移动端 wake 异常与非法广播；测试夹具提速（poll_interval / 离线桩）等。
- **P3 112 条**：CLI 参数校验与 JSON 契约、前端交互、扩展、移动端、检测规则与审计工具、文档与
  workflow 守卫等。

## [2.17.0] - 2026-12-29

### 安全与修复（v2.16.0 全量审查：P1 1 条 + P2 14 条 + P3 53 条）
- **计划任务（P1）**：`bootstart.register_task` 的「给了账户密码」分支原来把 SecureString 传给
  `Register-ScheduledTask -Password`（该参数是 [string]，实际存下的是字面量 SecureString，开机
  登录必失败）；改为直接把子进程环境变量里的明文交给 `-Password`。
- **服务端 / 中继**：`_read_body` 与 JSON 脱敏捕 RecursionError 按 400（深层嵌套 JSON 不再 500
  并刷 events）；WOL 中继请求体读取加总截止时间（drain 2s）与并发连接上限；`/api/wake-plans` 与
  `/api/devices` 的显式 JSON null 不再变成 'None'；绑定 `do_HEAD`（HEAD 请求不再 501）；SECURITY.md
  跨站边界描述与实现对齐。
- **脱敏 / 采集 / 探测**：capture `_scrub_kv` 认引号包住的 JSON 键；`_TeeStream` 落盘前过
  stealth.scrub，bundle 日志尾部再过 scrub；`_needs_url_encoding` 按 `&` 切段；charset 解压加
  4MB 上限；discovery 首层 302 跳转计入 NESTED_PAGE_LIMIT；bundle extra_fields 的 URL 去查询串。
- **登录协议**：`http_login` 落在「已认证」成功页 → already_online；`capture_login` 门禁改
  host:port；logout urljoin 捕 ValueError；srun E0000 大小写；GET 登录 detail 去查询串（不再
  回显含密码的 final_url）。
- **监控 / 存储**：`portal.login` 各路径与 `wifi.connect_campus_wifi` 接入 stop（stop 超时后
  start 不再静默失效）；决定结果路径的 add_event 全走 `_safe_add_event`；ddns / usage 接 stop；
  中断时返回 skipped/interrupted；ddns 节流负差值；只读（0444）库不再被 chmod 0600 补写位；
  usage 采样只统计 supported 项；int 设置捕 OverflowError（存量 Infinity）；README 补
  `CAMPUSNET_HOME` 行。
- **CLI / OpenAPI**：openapi tag 取 `/api/<资源>` 段；CLI add `--portal` strip 后校验并调用
  validate_account；wifi --json stdout 纯 JSON；curl --apply --json 提示改 stderr；failover
  提权传 as_json。
- **前端 / 扩展 / 移动端**：api() 合成错误对象不再当业务结果（synth）；accountSkipText /
  probeNow paused / loadUsageHistory / settings 加载失败重试 hint；扩展升级后检测 host 权限
  缺失并提示重新授权、alarm skipped 不误报掉线；移动端端口越界校验、`_connect` 防重入；
  options / popup 行为测试。
- **运维 / 检测 / 文档**：QoS 按每个 exe 建策略（String 单值）；shortcuts 用
  `-EncodedCommand`；powerprep deviceenablewake 只给设备描述；setup_flow 冻结版解释器与
  stderr 解码；install.ps1 逐候选校验 Python；PowerShell 探测统一；7 条 Sigma 规则补单文件
  exe（`campusnet.exe` / `campusnet-*.exe`），DET-S6-02 补 msedge / headless_shell；sigma_lite /
  verify_network / audit_verify 校验补强；威胁情报底稿计数更新；CI 主机标识扫描改逐提交、
  release verify 补 ruff 与浏览器交互；README / CONTRIBUTING 命令与红线对齐；6 条慢测 / 假阳性
  测试修正（15s → 1s 级）。
- **流程**：v2.15 明细 JSON 逐条补 status / commit；新增 test_review_artifacts；`.gitattributes`
  增 `*.md text eol=lf`。

## [2.16.0] - 2026-12-28

### 安全（v2.15.0 全量审查：P1 4 条 + P2 40 条 + P3 108 条）
- **账号写接口主机门禁**：门户地址比较改 host:port——旧 `portal_url` 为空的 pppoe/dot1x 账号
  改到任意主机也要求重新填写密码；同主机换端口 / 换 scheme 同样拦截；`extra_fields` 的
  `captive_api` / `capport_prefer_user_url` / `capport_insecure` 变更也纳入门禁；monitor 只采用
  与账号门户同 host:port 的 capport user-portal-url。
- **登录判定**：`http_login` / `capture_login` 遇分类器非终态 failed 先探活确认，放行即成功；
  明确的凭据错误（含「用户名不存在 / 账号不存在 / AC 认证失败」）仍为终态、不探活。
- **扩展 UI（MV3 CSP）**：popup.html / options.html 内联脚本抽成 popup.js / options.js 外链，
  MV3 默认 CSP 下扩展弹窗与设置页恢复可用。
- **服务端**：公开接口 JSON 孤立代理项 / Infinity 按 400 不 500；pair/claim 过期 / 已用 / 锁定分支
  同受来源限速；请求头 / 体读超时改总截止时间 + 并发连接上限 64；密码字段只收字符串（空白 =
  未提供、非字符串 400）；`extra_fields` 类型非法 400 不再清空；`PUT /api/settings` 热更新在跑的
  监控；测速入口畸形 URL 400。
- **采集 / 凭据 / 探测**：capture 敏感词三表统一并覆盖 X-Auth / URL userinfo；GET 模板
  `[[USER]]` / `[[PW]]` 按上下文 URL 编码；bundle events.json 脱敏账号名 / URL 查询串 / KV；
  discovery 深挖改 BFS + 全局预算；凭据导入去掉空门户 / 空用户名的强预检；updater `*.sha256`
  旁路接线；ddns 畸形 URL 兜底；POSIX 已有密钥文件收紧 0600 + doctor 密钥权限检查；urlsplit
  统一走 `safe_urlsplit`（Windows 3.10 与 3.11+ 行为一致）。
- **登录协议**：02-drcom 不再抢 ACSetting 页；LoginForm 跳过隐藏域猜账号；submit_button 生效；
  capture_login 保留模板 method；browser_login 启动 / launch 异常折 LoginResult；charset latin-1
  降级；srun not_online_error 判离线；logout drcom 走 ip/mac 别名；dot1x profile 名 / 安全 XML
  文件名；ruijie.logout GET 回退 `&` 拼接；parse_forms 剥 script / 注释、未闭合 form 截断。
- **监控 / 定时**：stop 时提前中断改 skipped（不改在线状态、不计失败、不误伤手动检测）；慢步骤
  （探活 / 质量采样 / DDNS / 用量 / 通知）响应 stop；账号锁等待可被 stop 打断；质量采样支持多目标
  probe_url；failover restore 只清恢复成功的 metric + 跨进程锁；usage 时钟回拨、采样失败事件可达；
  wifi 告警去重。
- **存储 / CLI**：init_db 先只读 PRAGMA 再切 WAL；env 端口非法回退默认；token_text 只读；WAL /
  journal 权限收紧；`--portal` 校验 netloc；`usage --account` 负数拒绝；wifi connect 空 patterns
  400；openapi 响应码按路由；bind interface 校验。
- **前端 / 扩展 / 移动端**：api() 恢复分项结果与真实原因；设置页加载守卫；monitor stop /
  progress seq 倒退 / #pair= 失败提示 / 手动登录 hold / quality_score 0 / 停用与 skipped 账号；
  扩展 409 忙、/api/check 超时 60s 不回落双登录、门户留空仍交本地服务（/api/check 超时不回落）；
  移动端路径前缀、唤醒目标 host、relay 校验、禁重定向、TLS 提示、controller 释放。
- **运维 / 检测 / 文档**：shortcuts cmd 引号、UAC 提权、CREATE_NO_WINDOW 补齐、wifi Linux/macOS
  读 SSID、doctor 首次建目录、macOS 延迟关机分离执行、bootstart verify / uninstall、powerprep
  解析、speedup QoS 应用名；DET-S5-02 补 reg.exe、DET-S6-02 补 node.exe、DET-S1-02/03 补 pwsh、
  新增 DET-S3-05 / NET-S3-05、portal.rules `http.accept_enc`；audit 退出码 / `--only` / 占位符；
  README / CONTRIBUTING / 自测指南等 15 处对齐；CI 发布校验改六格矩阵、远端 tag sha 比对、
  发布说明取 CHANGELOG、主机标识历史扫描按基线把关。

## [2.15.0] - 2026-12-28

### 安全（全量审查 P2 剩余 56 条 + P3 99 条）
- **登录协议**：SRUN 提示抓取跟 302、绑卡不再短路；browser_login 多余填表有预算、打开失败折成错误；
  dot1x 触发后复检再报成功；eportal 补 `user_ip` 别名；profile 失败标记优先于成功标记；
  `classify_response` 接受 301/307/308；`parse_forms` 认 `<select>` 与无 type 的 `<button>`；
  嵌套登录页 302 跟随；复检改用 `probe_configured`；有线 802.1X 默认接口枚举；
  ePortal 规则去掉 `wlanuserip` 指纹、锐捷补 `interface.do`；PPPoE 凭据先入系统凭据库再拨号
  （条目不存在时仍回退带口令的 rasdial）；
  auto_login 保留最具体失败原因。
- **服务端 / 监控**：配对 URL 按 TLS 出 scheme 并校验 Host；手动 login/logout 与 check_all 互斥；
  quiet_hours 不再被 UNKNOWN 升级误伤；`stop()` 等待覆盖阻塞步；`confirm` 严格布尔；
  `/api/bootstart/install` 带密码要求 TLS 或回环；`/api/check` 抢锁返回 409；failover 互斥；
  wake plan 标记隔离；无启用账号不空转；设置项数值范围校验；模板路由 405；monitor 周期裁剪
  接上 `portal_sessions`；凭据导入/导出校验与原子落盘；令牌文件读失败不再静默覆盖；
  `portal_url` 要求 netloc；客户端断连不记 API 异常事件。
- **采集 / 探测**：capture 模板不再落 Authorization/令牌头与编码凭据，回显与 `--json` 用模板化 URL；
  `parse_curl` 支持 `-u/--user` 与粘连短选项；discovery 302 只跟 http(s)；probe 200 空正文
  不再判在线；updater 缺摘要拒绝落盘 + 主机/重定向白名单；bundle 备注名 / URL 脱敏。
- **界面 / 扩展 / 移动端**：进度基线与在途锁；暂停倒计时用服务端 `pause_remaining`；移动端表格横滚；
  通知密钥与 Webhook 改密码框；扩展「立即检测」带 force、`host_permissions` 收窄 + optional；
  SW 缓存回写；tablist ARIA 与焦点陷阱；移动端 ping 捕 TLS 异常、baseUrl 取 origin。
- **运维 / CLI**：bootstart 识别系统级 unit/LaunchDaemon、PowerShell 输出按控制台代码页解码；
  shortcut 桌面不可写不崩；`tune --dns` 回滚原始 DNS；子进程 `CREATE_NO_WINDOW`；`enabled=false`
  插件不执行；`ddns --configure` 缺项退出 2；egress gaierror；Docker 基础镜像回退 3.13 并钉摘要；
  pip 依赖钉版本；Tailscale sidecar 钉版本与摘要；`config.example.yml` 改成真实设置速查。
- **检测工装 / audit**：JA3 空字段编码为空串；`portal.rules` 补 MIUI / Firefox / Edg；
  sigma_lite 聚合与 `|re` 大小写不敏感；verify_* 输入错误退出 2；audit evidence 移出版本库；
  evidence 合并校验 spec/target 指纹。
- 文档一致性 14 处修正（README / CONTRIBUTING / 自测指南 / 深度研究）。

## [2.14.0] - 2026-12-27

### 安全（全量审查 P0/P1 + P2 加固）
- **P0 鉴权绕过修复**：绝对 URI 请求行 + 多前导斜杠（`GET http://x//api/settings`）经
  urlsplit 后 path 带 `//`，能命中 `_match_route` 的 `strip("/")` 模板却绕开
  `path.startswith("/api/")` 的鉴权 / 回环 / 同源门禁；`_dispatch` 把前导斜杠统一折成一个。
- **账号写接口门禁**：修改门户主机、或让 capture 模板指向其它主机而未重新填写密码 → 400；
  `capture_login` 拒绝与 `portal_url` 不同主机的模板（防写权限换走已存密码）。
- `bundle`：`ddns_config` 子键白名单脱敏（token_obf / key_id / zone / source_arg）。
- cURL 抓包：URL 查询串里的百分号编码 / base64 / md5 密码换成占位符；GET 登录字段从查询串识别。
- `serve --tls-cert/--tls-key` 必须成对；指定文件缺失直接报错，不再用自签证书覆盖用户文件。
- 自签证书签名补上 PKCS#1 v1.5 填充（此前签名不合法）。
- 账号 PUT 显式 JSON null 不再把字符串字段写成 `"None"`（此前会覆盖已存密码）。
- 密钥文件首建改为「写临时文件 → 原子硬链接落位」，并发读不会看到 0 字节半成品；
  密钥目录不可写时临时密钥在进程内缓存（此前每次调用都换）。
- 插件子进程加 `-X utf8`（`-I` 会忽略 PYTHONIOENCODING）；单文件冻结版不再拿自身 exe 当
  Python 解释器（可用环境变量 `CAMPUSNET_PYTHON` 指定）。
- 配对码锁定后继续重试不再写 events 事件（防未认证刷表）。

### 修复
- `browser_login`：探活已放行且非凭据错误时判成功；`classify_response` 先认成功页 URL
  （`srun_portal_success` / `success.html` / `portal_success`），不再误判「仍停留在登录页」。
- 主菜单提权重放：`cli.main(argv)` 记录本次参数，UAC 后重放它而不是进程 `sys.argv`。
- Linux WOL 检测锚定 `Wake-on:` 行（此前先命中 `Supports Wake-on:`）；`STANDBYIDLE` 的秒
  正确换算成分钟（回滚命令不再写错）。
- `charset.sniff`：响应头 ISO-8859-1 不再压过 meta 的 GBK。
- 质量采样被 stop() 打断时不再把半截样本（score 0）写入 history / 推进告警计数。
- 测试：conftest 自动把默认数据库指到临时文件（个别 CLI 用例不再写真实 database/campusnet.db）；
  Linux 上的提权用例不再 monkeypatch `os.name` 导致 pathlib 崩。

### 检测工装
- `DET-S2-02` / `DET-S3-04` / `NET-S2-01` / `NET-S3-04` 与 Suricata 规则改抓
  `Accept-Encoding: gzip, deflate`（缺真实浏览器必带的 `br`），重录 HTTP 夹具；
  新增 `test_current_stealth_headers_hit_http_rules` 用 `stealth.headers()` 真实输出防漂移。
- 修正 detection README / 威胁情报底稿的夹具计数与编码头描述。

## [2.13.0] - 2026-12-27

### 新增
- **Windows Toast 通知渠道**：设置项 `notify_channel=toast`（控制台渠道下拉同步）——本机弹出
  Windows 原生通知，不需要 key / URL；用系统自带 PowerShell 5.1 调 WinRT
  `ToastNotificationManager`（`ToastText02` 模板），文本经环境变量传入不走命令行。
  非 Windows、被系统拦截或超时返回失败但不影响监控。
- **接口变化即时叫醒（Windows）**：`netwatch.py` 用 `iphlpapi.NotifyIpInterfaceChange(AF_INET)`
  注册回调，接口 up/down 时 set 叫醒事件，监控循环的 `wait` 立刻返回、下一轮检测提前，不再
  干等 15 秒轮询；非 Windows 或注册失败退回纯定时轮询；`stop()` 也 set 叫醒事件立即退出；
  回调只 set Event 不阻塞。
- **故障排查包（`bundle` 子命令）**：`campusnet bundle --out campusnet-bundle.zip` 打一个
  zip：`info.json`、`doctor.json`、最近事件、脱敏 `settings.json`（key/url/token/密码类打码）、
  脱敏 `accounts.json`（用户名打码、附加字段 capture/header/token 类整项打码）、最近 3 个
  日志文件尾部（`--lines` 行）；不含数据库与真实凭据。

### 安全
- **CodeQL 代码扫描告警处置**（28 条）：
  - 会话缓存键从裸 SHA-256 改为 PBKDF2-HMAC-SHA256（120k 次迭代）；
  - 协议兼容用到的 md5 / sha1（SRUN 的 H(密码, challenge) 与校验和、门户密码编码的
    md5 / sha256 模式、抓包模板的 md5 匹配）统一加 `usedforsecurity=False` 并注明
    「协议兼容，非安全哈希」；
  - `egress.stun_query(source_ip=...)` 绑 socket 前校验必须是单播 IPv4，拒绝
    `""` / `0.0.0.0` / 组播 / 回环（此前可被绑到所有网卡）；
  - 测试里的 TLS 上下文显式 `minimum_version=TLSv1_2`；URL 相关断言改用正则 / 集合
    相等；扩展测试脚本的 `<script>` 正则补 `i` 标志；`utils/mock_portal.py` 启动
    输出不再打印演示密码；
  - CLI 打印的表单字段名 / 编码方式 / 选项名等元数据改用运行时拼键与常量，避免
    CodeQL 敏感数据启发式把「字段名」误判成「密码值」（已确认不是机密）。
- **依赖与凭据**：仓库仍零第三方运行时依赖；`bundle` 排障包对账号名打码，对
  notify / ddns / capture / header 类字段打码。

## [2.12.1] - 2026-12-27

### 修复
- **Python 3.10 测试收集**：`test_capture.py` 用了 Python 3.12 才允许的同型嵌套引号
  f-string（PEP 701），3.10/3.11 下 `pytest` 收集直接报语法错；改为单引号内层。
  运行时模块本身 3.10 兼容，无需改动。
- **dot1x 用例偶发失败**：`test_connect_lan_runs_three_steps_and_cleans_temp` 的
  「凭据没进命令参数」断言会扫到 `mkdtemp` 的随机临时路径，随机后缀偶尔含 `pw`
  导致 Linux CI 偶发红；改为先过滤 `filename=` 路径再断言。

## [2.12.0] - 2026-12-27

### 新增
- **cURL 抓包回放（`curl` 子命令）**：浏览器 F12 手动登录一次，复制登录请求为 cURL
  （bash 与 cmd 风格都认）→ `campusnet curl --file req.txt --account 1 --apply`：解析出
  提交地址 / 方法 / 请求头 / 表单字段（urlencoded、扁平 JSON、原始正文），按值（明文 / base64 /
  md5 / md5_base64）或字段名认出账号与密码字段，替换为 `[[USER]]` / `[[PW]]` / `[[PW_B64]]` /
  `[[PW_MD5]]` 占位符，模板里不留明文；写入账号的 `extra_fields.capture` 后 `http_login` 走
  `capture_login` 回放（先 GET 门户落地页建 Cookie，再按抓包的头与字段提交）。JS 渲染、没有
  `<form>` 的门户也能登录；`login_mode=auto` 遇到 capture 账号直接只跑 `http` 回放。
- **版本更新下载（`update` 子命令）**：`campusnet update [--check] [--download [DIR]]
  [--asset 名字]` 对比 GitHub 最新 Release；`--download` 按平台挑资产（windows-x64.exe /
  linux-x64 / linux-arm64 / macos-arm64），`.part` 临时文件下载完按 Release API `digest`
  校验 sha256（失败删除，未给 digest 如实标注）。
- **TUN/代理干扰自检**：`doctor` 新增「代理/TUN 干扰」项——默认路由里出现 Clash/Mihomo 等
  TUN 的 `198.18.0.0/15` 虚拟网关时 WARN 并提示把校园网网段与门户 IP 设为 DIRECT 或关掉 TUN。
- **Captive Portal API（RFC 8908 / RFC 8910）**：账号附加字段 `captive_api=<API 地址>` 后，
  监控先 GET 该 API（`Accept: application/captive+json`）：`captive=false` 直接判在线、
  不探活；`captive=true` 直接按掉线登录，`user-portal-url` 在账号没填门户或开了
  `capport_prefer_user_url` 时替代门户地址；API 不可用回退普通探活，`--force-login` 不走捷径。
  `captive=false` 时仍按 `session_keepalive` 周期保活；`user-portal-url` 查询串里的
  `wlanuserip/wlanacip/wlanacname/mac` 也会记给 ePortal。新增 `capport` 子命令
  （`--url/--timeout/--insecure/--json`）；DHCP option 114 原始报文仍需抓包或管理员权限，
  地址用附加字段显式给出。
- **302 跳转参数自动抓取（ePortal）**：探活被 302 到门户时从跳转地址查询串抓
  `wlanuserip/wlanacip/wlanacname/mac`（`userip` 也映射），按「精确地址 → 去查询串 → origin」
  三级索引缓存 15 秒并按绑定源地址隔离；`login_mode=eportal` 自动带入，附加字段 /
  `--option` 覆盖（显式 `ip` / `user_ip` 会盖掉抓到的 `wlanuserip`）。
- **多网络方案自动匹配**：账号附加字段 `match_ssid`（SSID 关键字，只按逗号分隔）与
  `match_gateway`（默认网关 CIDR / 前缀）都配时按 AND 判定；网关取路由表里通向门户的默认路由
  （绑定网卡优先，跳过 Clash/Mihomo TUN 的 `198.18.0.0/15` 虚拟网关）；不匹配当前网络的账号
  在网卡解析前就跳过（不探活不登录），状态记 unknown（`skipped=true`，不参与「连通未确认」升级），
  同一网络状态只写一条事件；配了 `wifi_auto_connect` 时先连回校园网再匹配；`--force-login` 不受限。
- **空闲超时阶梯探测**：`idle-probe` 子命令按「等 N 秒 → 探活」阶梯（默认 1800 起、每轮 +900、
  上限 10800，`--factor` 可改乘数）测出会话空闲多久掉线并打印区间，用于设置
  `session_keepalive_interval`；只读探活、不发登录请求，绑定网卡的账号也从该网卡探活；
  `--start` 大于 `--max-wait` 退 2。测空闲超时前需停掉后台监控（它会定时探活刷新会话）。
- **经典 ACSetting ePortal（`login_mode=eportal`）**：旧一代 Dr.COM / 华为 AC 的
  `POST {origin}/eportal/?c=ACSetting&a=Login&wlanuserip=…&mac=…`，表单
  `DDDDD/upass/R1/R2/R3/R6/para/0MKKey`；`Msg=00/0` 判成功、`msga` 当失败原因，
  兼容「已经在线」「认证成功」文本；门户地址没写端口时按 80 → 801 → 803 依次尝试；
  新增 `12-eportal.json` 适配规则（`discover` / `auto` 会用 `eportal`），控制台与 CLI
  `--login-mode eportal` 同步；注销走通用注销入口。
- **暂停时段（`quiet_hours`）**：设置项形如 `23:30-07:00`（可跨午夜）；窗口内账号掉线
  时监控跳过自动登录（探活照常），状态记 unknown 不计失败、一天一条事件不刷屏，
  窗口结束下一轮自动恢复；`--force-login` 与手动登录不受限制。设置页新增输入框，
  `PUT /api/settings` 校验格式（非法 400）。
- **浏览器登录失败截图**：Playwright 模式在「表单没渲染出来 / 填写失败 / 点击失败」时
  把当前页面截图存到日志目录（`browser-fail-<时间>.png`），路径写进 `detail`；
  截图失败不影响原始错误。
- **自动识别登录（`login_mode=auto`）**：打开门户页按 profiles 与正文特征识别厂商，
  候选顺序（最多 3 个）逐个尝试 `srun / drcom / ruijie / http`，命中即停；凭据被拒
  （terminal）立即停手；按规则自动采用建议的密码编码。CLI `--login-mode auto`、
  控制台登录方式下拉「自动识别」、API 校验同步放行；`auto` 账号注销时按 URL 特征
  挑协议并退回通用注销。
- **Dr.COM 旧版兼容**：取不到 `loadConfig` 的 `rcn` 令牌时不再直接判死，按旧版 ePortal
  JSONP 直接请求 `portal/login`（不带 `rcn`）；`detail` 标注 `rcn=yes/no`。
- **SRUN 页面提示嗅探**：抓门户页解析 `CONFIG.ip` 时顺带记录 `ac_id` 与 `enc`（`srun_*`），
  `srun_config_for` 免二次请求直接采用；显式附加字段仍优先。
- **CLI `--option KEY=VALUE`**：可重复，任意注入认证附加字段（如旧版 Dr.COM 的
  `R1/R3/para`），优先于 `--extra`；格式错误退 2。

## [2.11.0] - 2026-12-26

### 新增
- **多网卡多拨（账号绑定网卡）**：`add --interface "以太网 2"`（别名 `--iface`）、
  `bind <ID> <网卡名|本机IPv4>`（`--clear` 解绑，不带参数列出全部账号的绑定与解析
  结果）。账号把 HTTP 系登录（http / srun / drcom / ruijie）、探活、SRUN `ip`
  参数、手动登录与注销的源地址固定到指定网卡（urllib `source_address`，
  portal / probe / srun / drcom / ruijie 全链路；浏览器登录与 PPPoE/802.1X 不走
  这条链路），一块网卡一个账号、互不顶号；网卡解析失败直接判 `failed` 并跳过登录，
  绝不退回默认路由登错号；留空行为与旧版一致。schema v9 新增 `accounts.interface`（旧库自动补
  列），API 与凭据导出/导入同步，控制台账号表单新增「绑定网卡」下拉，新增
  `GET /api/network/interfaces` 枚举本机网卡。
- **定时用量采样 + 今日增量**：监控循环按 `usage_sample_interval`（默认 1800 秒，0=关闭，最小 60）
  自动只采启用账号；CLI `usage --summary`、API `GET /api/usage/summary`，控制台「会话用量」
  面板新增「今日增量」表——当天相邻采样只累加正差值，重连归零不会把全天算成负数。设置页新增
  采样间隔、余额告警阈值、已用流量告警（GB）三项；`PUT /api/settings` 白名单同步放行，
  并新增 float 类型校验。
- **通知渠道补齐**：新增 PushPlus（推送加）、飞书自定义机器人、Gotify（key 填
  `host/app_token`，支持 `http://` 自建内网地址）；设置页渠道下拉同步，负载形状见
  `notify.build_channel_request`。
- **DDNS 多域名**：`--domain a.example.com,b.example.com`（逗号分隔、去重、统一小写）；
  多个域名共用服务商 / Zone / TTL / 记录类型，`--update` 逐域更新；某一域失败不阻塞其余
  （`results` 逐域结果、`errors` 失败清单，CLI 退出码 1、API 顶层 `ok=false`）；
  `ddns_last.records` 按域名记账，旧单域名配置与旧 `LAST_KEY` 自动兼容；状态与控制台
  显示域名列表和域名数。
- **DDNS IP 来源选择**：`--source` 新增 `interface`（`--source-arg 以太网` 网卡名/子串或
  本机地址；A 走 `access.local_ipv4_addresses`，AAAA 走 `ipv6.local_ipv6_addresses`，
  POSIX 补 `ip -o -6` / `ifconfig` 解析）与 `api`（`--source-arg https://...`，响应支持
  纯文本、JSON、`ip=1.2.3.4`，自动挑符合记录类型且非回环/链路本地的地址）；`local` /
  `public` 会清空 `source_arg`；状态只报 `source_arg_set`（API URL 不回显），控制台新增
  「IP 来源」行。
- **DDNS `source=command`**：`--source command --source-arg "echo 203.0.113.5"`（或任意
  输出 IP 的命令），子进程输出支持纯文本 / JSON / 多行，按记录类型自动挑地址；超时
  1–10 秒（跟随调用方的 timeout，status=2s、update≤5s），失败报退出码与 stderr 尾部、
  不回显命令本身；Linux/macOS 走 `/bin/sh`、Windows 走 `cmd.exe` 并隐藏窗口。

### 修复
- **设置值 0 被当成缺省**：`usage._int_setting` / `_float_setting` 不再用 `or default`，
  `usage_sample_interval=0` 与阈值为 0 现在真能关掉对应功能。

## [2.10.0] - 2026-12-26

### 新增
- **会话用量 `usage` + 趋势/阈值告警**：SRUN 门户 `rad_user_info` 免凭据读取本机会话的已用流量
  （`sum_bytes`）、在线时长（`sum_seconds`）、在线设备数与余额原始值（`user_balance` /
  `wallet_balance`，各校单位不同不做换算）；CLI `usage [--account ID] [--json]`、API
  `GET /api/usage`、控制台网络页「会话用量」面板；`--save` / `POST /api/usage/sample` 写入
  `usage_samples`（schema v8），`usage_alert_balance` / `usage_alert_used_gb` 只在跨阈值时写
  warning 事件并走通知；`--history` / `GET /api/usage/history` 看最近采样，`max_usage_samples`
  控制保留条数；其他登录方式明确提示没有通用用量接口。
- **SRUN 运营商后缀**：附加字段 `user_type`（或 `domain`）自动拼成 `学号@cmcc`；账号里已显式
  带 `@` 的不重复追加；CLI `add --user-type cmcc`。测试：`test_usage.py` 10 项 +
  `srun.session_info` 3 项 + 存储 1 项 + CLI 3 项 + API 路由 3 项。
- **DDNS 动态域名**：支持 Cloudflare（API Token + Zone ID）、阿里云 DNS（AccessKeyId /
  AccessKeySecret + 主域名，RPC HMAC-SHA1 签名）、DNSPod（SecretId / SecretKey + 主域名，
  TC3-HMAC-SHA256 签名）；`ddns --configure` 保存配置，密钥经 `crypto.obfuscate` 加密存
  settings（`CAMPUSNET_DDNS_TOKEN` / `CAMPUSNET_DDNS_KEY_ID` 优先）；`--source local` 取本机
  默认路由 IPv4、`--source public` 取 HTTP 出口公网 IP；`--record-type AAAA` 取 IPv6 默认
  出口源地址写 AAAA 记录，三家服务商都支持；IP/记录类型未变跳过，`--force` 强制、
  `--dry-run` 只预览；监控按 `--interval`（默认 300 秒，最小 30）自动更新，失败写 warning
  事件；更新成功可按 `notify_events` 的 `ddns` 分类走通知（控制台有开关）。CLI `ddns`、
  API `GET /api/ddns` / `POST /api/ddns/update`、控制台「动态域名 DDNS」面板。测试
  `test_ddns.py` 18 项 + CLI 4 项 + API 路由 1 项 + 监控钩子。

## [2.9.0] - 2026-12-25

### 新增
- **双网卡主备 `failover`**：列出物理出口与接口度量，`--probe` 绑源地址 TCP 探测；`--switch` 把目标
  接口度量压到 1、其它网关网卡抬到 50（VPN/TUN 默认不动）；`--auto --primary/--backup` 自动选主备；
  切换前保存原度量，`--restore` 写回；需管理员，只影响新连接。API `GET /api/failover`、
  `POST /api/failover/switch|restore`；控制台网络页「双网卡主备」面板；测试 `test_failover.py` 18 项。
- **无线 AP 扫描与优选 `wifi --scan/--best`**：解析 `netsh wlan show networks mode=bssid`（中英文标签），
  列出 SSID / BSSID / 信号 / 频段 / 信道 / 认证；`--best` 按信号与 5GHz 加权挑最佳已保存 AP 连接，
  `wifi --connect` 也改为优先挑信号最好的已保存 AP；API `GET /api/wifi/scan`、`POST /api/wifi/connect`；
  控制台网络页「无线 AP」面板；测试新增 12 项。
- **出口/NAT 体检 `egress`**：标准库 STUN Binding（XOR-MAPPED-ADDRESS）+ 同一 socket 多服务器映射比较，
  判定 endpoint-independent / address-port-dependent / 多出口；UDP 被拦时退回 HTTPS（Cloudflare trace / ipify /
  ifconfig）取公网 IP。CLI `egress [--json]`、API `GET /api/egress`、控制台网络页「出口/NAT」面板；
  测试 `test_egress.py` 8 项。
- **WOL 中继（跨路由器远程开机）**：新增 `power relay` 在 NAS / 常开小主机 / 有 Python 的路由器上
  跑一个仅标准库的 HTTP 中继，接收带 Bearer 令牌的 `POST /wake`，在 LAN 内发魔术包；只允许全局广播
  或本机网段定向广播，可用 `--allow-mac` 锁 MAC，`GET /healthz` 免令牌。配套
  `power wake --relay http://<中继>:8787 --relay-token <TOKEN> --mac ...`；`power wake` 的说明里
  补了 UU 远程同类模型的解释。测试：`test_relay.py` 7 项 + CLI 2 项。

### 修复
- **failover 跨平台**：平台判断收进 `_is_windows()`，`--dry-run` 在 Linux 也输出切换计划；非 Windows
  真切换在写库前拒绝，避免留下无法 restore 的度量记录；测试钉住 Windows 分支，Linux CI 四例失败修复。
- **手动登录 / `--force-login` 解除手动下线暂停**：登录成功后监控不再继续跳过账号，界面不再卡「已下线」。
- **暂停到期前端自动翻牌**：账号签名改「当前是否暂停」布尔，10 秒轮询后「恢复」自动换回「下线」。
- **暂停表并发安全**：`logout_pauses` 的读改写加锁；写失败按未暂停处理。
- **边界校验**：`max_retries` 夹 1–20；API 对 `max_retries` / `enabled` / `probe_url` 非法值返回 400；
  CLI `--extra '[]'` 返回 2 而不是 traceback；`Store()` 移到参数校验后。
- **SRUN 注销**：`res=fail` 且 `error` 为空时不再误判成功。
- **POSIX 日志权限**：日志文件收紧到 0600。
- **文档**：`SECURITY.md` 跨站放行接口改为实际 6 条；README `speedtest --history 20` 改为
  `--history --limit 20`。

### 安全
- HTML 响应新增 CSP（`default-src 'self'` / `frame-ancestors 'self'` 等，保留内联脚本样式所需
  `unsafe-inline`）。
- 通用 HTTP 注销只允许与门户同 host 的入口，避免被门户页里的外链当成内网请求代理（SSRF）。
- GitHub Actions 全部固定到 commit SHA（35 处），降低 tag 被移动的供应链风险。
- 自签 TLS 证书已轮换；`SECURITY.md` 记录历史私钥清理方法（`git filter-repo`）。

## [2.8.0] - 2026-12-25

### 修复
- **数据库只增表自动裁剪**：`quality_samples` / `speed_tests` / `login_attempts` 的 prune 函数此前
  没有调用方（`quality_samples` 默认 60 秒一行会无限涨）。现在 `Monitor.check_all` 每小时顺带
  裁剪一次（默认质量样本与测速历史各留 2000 条、登录尝试留 7 天，可用设置
  `max_quality_samples` / `max_speed_tests` / `login_attempts_keep_days` 调整）；单表失败不影响其它表。
- **本机用户名路径脱敏**：`doc/自测指南.md`（随发布包分发）与 `audit/*`、旧审查报告里的
  `C:\Users\<用户名>\…` 改成 `%USERPROFILE%` / `user` 占位；`utils/check_distribution.py`
  新增「疑似本机用户路径」规则（占位写法不算），防止再漏。
- 测速事件消息：`both` 记「下行 X Mbps / 上行 Y Mbps」、逐网卡记「逐网卡最佳 X Mbps」，
  不再出现 `None 流 × None 秒`。
- `ApiAuth` 发放新会话时顺手清理过期会话（`_sessions` 不再随登录次数只增不减）。
- 控制台与扩展的 3 处枚举值 class 插值补上 `esc()`；`tests/test_storage.py` 的 sqlite 连接
  改用 `closing` 关闭（消掉 6 条 `ResourceWarning`）；CHANGELOG 补齐 2.1.1–2.7.0 的
  compare 链接引用。

### 新增
- **主动注销 `logout`**：按登录方式调对应门户的注销接口——SRUN `action=logout`（再用
  `rad_user_info` 复核会话是否消失）、Dr.COM 新版 ePortal `/portal/logout`（真实账号优先，
  失败退回 drcom/123 参数表）、锐捷 `InterFace.do?method=logout`、通用 HTTP 门户自动找
  「注销 / 下线 / logout」链接或表单、PPPoE `rasdial /disconnect`、无线 802.1X
  `netsh wlan disconnect`；`--account` 指定账号（只有一个时可省略）、`--all` 批量、
  `--json` 输出。注销后默认**暂停自动重连 10 分钟**（`--pause` 秒数可调，0 关闭），
  避免监控下一轮又登回去；`--resume` 立即恢复。API 新增
  `POST /api/accounts/{id}/logout`（可带 `pause_seconds`）与 `POST /api/accounts/{id}/resume`，
  `GET /api/accounts` 返回 `paused_until` / `pause_remaining`；Web 控制台账号行加「下线 / 恢复」按钮。
  暂停状态存 settings（`logout_pauses`），不改账号的 enabled 配置。
- **SRUN `ac_id` 自动识别**：`srun_config_for` 在附加字段没配 `ac_id` 时，从门户地址查询串
  取 `?ac_id=`（`srun_portal_pc?ac_id=8`）；`discover` 对 SRUN 门户也把 `ac_id` 写进建议的
  附加字段。优先级：附加字段 > 地址栏 > 默认 1。
- **上行测速 `speedtest --upload` / `--both`**：每条流一条 keep-alive 连接，每轮 POST 16 MiB 到
  Cloudflare `__up`（实测 16–64 MB 整包可收，512 MB 会被 RST），发完读响应复用连接再发下一轮；
  `--both` 先下行再上行；历史 kind 记 `upload`，`--both` 拆成 `download` + `upload` 两条；
  API `POST /api/speed/test` 支持 `upload: true` / `both: true`；Web 控制台加「上行」开关。
- **`repair` 网络修复命令**：`ipconfig /flushdns`（清 DNS 缓存）、`netsh interface ip delete arpcache`
  （清 ARP 缓存）为默认两步；`--all` 加 `ipconfig /renew` 重取 DHCP 租约；`--reset` 加
  `netsh winsock reset` 与 `netsh int ip reset`（需管理员、重启后生效）；`--dry-run` 只列命令，
  `--json` 输出结果；Windows 上非管理员自动弹 UAC 提权重跑（`--no-elevate` 可关）。

## [2.7.0] - 2026-12-25

### 新增
- **Web 控制台接入测速历史 / 绑定测速 / IPv6**：网络页的并发测速加了「逐网卡」「IPv6」开关与「绑定网卡名或 IP」输入框（逐网卡勾上时绑定框禁用），结果表展示逐网卡明细与来源；下方新增测速历史表（类型、Mbps、流 × 秒、延迟增量、来源；带刷新与清空）和 IPv6 体检面板（地址 / 默认出口 / 探测延迟，可勾「顺便 IPv6 测速」）。顺带修了 `api()` 对 `ok:false` 但只给 `errors` 数组的响应（测速失败）只显示「HTTP 200」的问题，现在会带出具体错误。
- **IPv6 体检与测速**：新增 `ipv6` 命令（`ipv6.py`：枚举可用 IPv6 地址、找默认出口源地址、
  对 Cloudflare / Google / Quad9 的 IPv6 字面量做 TCP 握手计时；`--speed` 再强制走 IPv6
  测速；`--json` 输出报告）；`speedtest --ipv6` 只解析 AAAA 走 IPv6 连接测速（没有 IPv6
  路由时如实报错，不回落 IPv4），历史 kind 记 `ipv6`；API 新增 `GET /api/ipv6`，
  `POST /api/speed/test` 支持 `ipv6: true`。

## [2.6.0] - 2026-12-25

### 新增
- **多网卡绑定测速**：`speedtest --bind 网卡|IP` 把连接绑到指定网卡的源地址上测速；
  `--per-interface` 对每块物理网卡各测一遍（默认 2 流 × 3 秒），列出各自吞吐与最佳出口；
  API `POST /api/speed/test` 新增 `bind` / `per_interface` 字段；历史 kind 记为 `bind` / `interfaces`。
- **测速历史**：每次成功的 `speedtest`（含 `--multi` / `--max` / `--bufferbloat`）与
  `POST /api/speed/test` 自动记一条到 `speed_tests` 表（时间、类型、Mbps、流数、秒数、来源、
  bufferbloat 增量与分级）；`speedtest --history [--limit N]` 列表查看、`--clear-history` 清空；
  API 新增 `GET /api/speed/history` 与 `POST /api/speed/history/clear`。
- **网卡高级属性进 `tune --max`**：按关键词调物理网卡的 `*InterruptModeration` / `*EEE` /
  `AdvancedEEE` / `EnableGreenEthernet` / `GigaLite` / `PowerSavingMode`（全关）、`*RSS`（开）、
  `*NumRssQueues` / `*ReceiveBuffers` / `*TransmitBuffers`（取驱动候选表最大值，无候选表时取
  max(当前, 默认×2)）；驱动没暴露的关键词自动跳过，`tune --restore --max` 用
  `Reset-NetAdapterAdvancedProperty` 重置回默认，`-NoRestart` 不重启网卡。
- **PPPoE 宽带条目自动创建**：`pppoe --create --name 宽带连接 --user 学号 --password 密码` 走
  `rasapi32`（`RasSetEntryPropertiesW` / `RasSetCredentialsW`）在当前用户电话簿建好
  PPPoE 条目并保存凭据，不需要管理员、不用先去系统设置手建；`--list` 列条目、`--delete`
  删除。`pppoe` 拨号与 `login_mode=pppoe` 登录在条目不存在（rasdial 623）时自动先建再拨。
- **无线 802.1X 凭据自动注入**：`dot1x --wlan SSID --user 学号 --password 密码`（及
  `login_mode=dot1x` + `dot1x_ssid` 的账号）在装完 WPA2-Enterprise 配置后，经
  `wlanapi.WlanSetProfileEapXmlUserData` 写入 PEAP-MSCHAPv2 的 EAP 用户数据，
  Windows 连接该 SSID 时不再弹账号密码框；`dot1x_allusers="1"` 写所有用户凭据。
- **`tune --fix/--restore` 自动提权**：Windows 上非管理员直接跑会自己弹 UAC 并以管理员
  身份重跑（提权窗口的输出写进临时日志再回显在原终端）；`--no-elevate` 可关掉这个行为。
- **`speedtest --bufferbloat`**：空载 ping 默认网关 → 边下载边 ping → 给出空载 / 满载
  延迟、增量 `bloat_ms` 与 A–F 分级；下载源不可用时如实报错，不把「没造出负载」误判成 A 级。
  `POST /api/speed/test` 传 `bufferbloat: true` 同效。

## [2.5.0] - 2026-12-24

### 新增
- **802.1X 与 PPPoE 接入（不再只做 Web 门户）**：`login_mode` 新增 `dot1x` / `pppoe`，
  断线重连时由监控自动调用。新增 `dot1x` 命令（`--lan 以太网 --user --password`
  装有线 PEAP-MSCHAPv2 配置 + EAP 凭据 + 重连；`--wlan SSID` 装无线 WPA2-Enterprise
  配置并发起连接；`--status` 列有线接口）与 `pppoe` 命令（`--name` 拨号 / `--disconnect`
  / `--status`）；`add` 新增 `--pppoe-name` / `--dot1x-interface` / `--dot1x-ssid`，
  且 `pppoe` / `dot1x` 账号可不填 `--portal`。XML 已按 Windows 实际校验过的结构生成
  （WLAN 写 `authentication=WPA2` + `useOneX=true`；EAP 用户数据按 PEAP-MSCHAPv2 样例）。
- **多源并发聚合 `speedtest --multi`**：把并发流轮询摊到 Cloudflare / OVH / Tele2
  多个镜像上，吞吐相加，用来分辨「对端按源限速」与「本机链路余量」；
  结果附 `urls` 列表，`/api/speed/test` 传 `multi: true` 同效，可与 `--max` 同用。
- **榨干模式 `speedtest --max`**：并发流 4 → 8 → 16 逐档加码，每档相对当前
  最佳吞吐涨幅 < 5% 即停（单连接被对端限速时才能摸到本机链路天花板）；
  返回 `ramp` 每档明细与最佳档结果，`/api/speed/test` 传 `max: true` 同效。
- **`tune --max` 追加两项可逆 TCP 设置**：`pacingprofile=always`（按 pacing
  平滑发包，减少突发丢包）与 `maxsynretransmissions=2`（掉线/换网后更快
  判失败重试）；`tune --restore --max` 一并回 default / 4。`tune` 体检新增
  「TCP 节奏整形（pacing）」与「SYN 重试次数」两项。

## [2.4.0] - 2026-12-24

### 新增
- **门户发现钻取一层，未知厂商也能 HTTP 直登**：发现流程拿到的常是门户重定向链上的
  外壳页。现在会顺着 iframe / frame / meta refresh / JS 跳转 / 302 重定向找真正的登录页，
  在壳页上也能识别出表单与厂商。没命中任何厂商规则、但页面上能解析出完整登录表单
  （且无验证码）的门户，建议登录方式从「浏览器登录」改为 **HTTP 表单登录**——
  只有出现验证码才升级到浏览器。
- **新增三族厂商规则**：深信服（`/ac/portal`、`/ssl/portal` 等）、城市热点（`/hotspot`）、
  通用 WLAN 认证（`wlanportal` / `wifiportal`），均为纯 HTTP 表单登录；
  门户候选路径同步扩充。新增一所学校 = 在 `profiles/` 加一条 JSON，不用改代码。
- **有线 + 无线全覆盖**：网关发现枚举每块物理网卡（以太网 / WLAN）分别推导候选网关并
  逐个扫描（默认路由出口优先，VPN/TUN 虚拟网卡被滤掉）；发现报告与 `discover` 输出列出
  每块网卡的地址与网关候选。新增 `run.py wifi` 总览命令与 `--connect` 立即连回；
  附加字段 `wifi_auto_connect: "1"` 打开后，无线不在校园网 SSID 上会从已保存的 WLAN
  配置自动连回（默认关，失败只告警）。登录仍以纯 HTTP 为主，浏览器只在有验证码时升级。

## [2.3.0] - 2026-12-23

### 新增
- **HTTPS 控制台（`serve --tls`）**：纯标准库生成 RSA-2048 自签证书（`selfcert.py`，
  SAN 含 localhost / 127.0.0.1 / ::1，`database/tls/`），`--tls-cert/--tls-key` 可用自己的证书；
  HTTPS 直连或反代声明 `X-Forwarded-Proto: https` 时登录 Cookie 自动带 `Secure`；
  `console --tls` 打开 https 地址；明文 HTTP 绑非回环地址时启动打印提醒。
- **离线诊断与插件接入 API / 前端**：`GET /api/diagnose`（`?mtu=1` 加测路径 MTU）、
  `GET /api/plugins`、`POST /api/plugins/run`；控制台「网络」页新增「离线诊断」与「插件」两个面板。
- **`tune --max` 激进档**：在 `--fix` 基础上关闭活动网卡的电源管理、给活动 IPv4 接口写
  `TcpAckFrequency=1` / `TCPNoDelay=1` / `TcpDelAckTicks=0`；`--restore --max` 逐项回滚。
  DNS 恢复改为只动 `--fix --dns` 记录的那张网卡（或当前静态 DNS 的接口），不再清掉其他网卡的静态 DNS。

### 修复
- **停止监控不再被质量采样拖住**：`quality.sample(stop=…)` 在 stop 置位后跳过尚未开始的 ping / DNS / HTTP 步骤；
  Linux 上首轮采样曾超过 `stop()` 的 5 秒等待，`test_start_and_stop_thread` 与 `test_running_loop_flag_cleared_after_loop_exit` 因此变红。
- **门户地址填整条门户页 URL 时 SRUN 直登必然失败**：`/cgi-bin/get_challenge`、
  `/cgi-bin/srun_portal`、`/cgi-bin/rad_user_info` 的路径被拼在带查询串的地址后面
  （`?ac_id=1&theme=pro/cgi-bin/...`），门户回 HTML，解析报「门户返回的不是合法
  JSON：」。现在接口统一按源站（scheme://host[:port]）拼路径，Referer 才用门户页本身。
- **开机自启相关测试不再依赖本机真实计划任务状态**：本机装过同名任务后，
  卸载/「干净机器」几个用例会因为没权限删真实任务而失败；现在把它们固定成
  「本机没有同名任务」的隔离环境。
- **500 不再回显异常消息**：只回 `服务器内部错误（异常类型）`，消息里的本机路径/内部细节只进事件日志。
- **质量评分不再把 HTTP 探针往返当 ICMP 延迟**：只剩外网探针可测时改走单独曲线（>100ms 每 ms 扣 0.15，封顶 15），
  `latency_ms` 不再被 canary 耗时顶替。
- **删除遗留常量**：`paths.DEFAULT_USER_AGENT`（Chrome/124，与隐身层 131 不一致）与无人调用的 `ensure_dirs()`；
  清掉 4 处未用 import。
- **隐身头补齐 `Accept-Encoding`**：`stealth.headers()` 增加 `Accept-Encoding: gzip, deflate`，不再被自家
  检测规则（NET-S2-01 / NET-S3-04「浏览器 UA + identity」）命中；`charset.decompress()` 统一解 gzip/deflate，
  portal / SRUN / Dr.COM / 锐捷的响应读取全部接入，压缩体也能正常解析。
- **密钥文件损坏不再丢旧密钥**：`~/.campusnet_obf.key` 读不出或长度不对时，把坏文件改名成
  `obf.key.corrupt-<时间>.bak` 备份后另生成新密钥，程序照常能用、旧 `v2.*` 密文仍有备份可恢复
  （原来直接覆盖，旧密文永久解不开）；新建改用 `O_EXCL`，`decrypt_blob` 的 `iterations` 限定 1000–10000000。
- **每日登录上限真正按次计**：重试循环内逐次扣预算，`limit=2` 时一轮最多打 2 次；连续 3 轮
  `STATE_UNKNOWN` 后切 `retry_interval` 复核；质量告警计数加锁并改一次性标志，不再漏发/双发。
- **服务端与前端加固**：静态响应加 `X-Frame-Options: SAMEORIGIN`；配对失败计数加锁；前端 401 分支加
  `!authPending` 守卫，登录提示不再每 10 秒被「会话已失效」顶掉并抢焦点。
- **跨机器兼容**：快捷方式改用带控制台的 `python.exe`（`pythonw` 下 `stdin/stdout` 为 None 时菜单
  自动换 `python.exe` 开新窗口）；`net session` 报 2114 时改用 `IsUserAnAdmin()`；`wmic` 被移除时
  回退 CIM 查主板；启动项 `.cmd` 对 `%` 转义并给所有参数加引号。
- **CI 门禁**：工作流安装 `pyyaml` 并把 `detection/`、`audit/` 测试纳入 `pytest` 命令（原来缺 PyYAML
  时检测回放整条 skip）。
- **插件输出边读边限流**：`plugins.run_plugin` 改 `Popen` + 读线程，超过 64 KiB 即判超限，不再等
  子进程结束才检查。
- **macOS 质量采样**：`ping_command` 增加 darwin 分支，`-W` 按毫秒传，不再恒判 100% 丢包。
- **文档**：`stealth_profile` 默认值改回 `chrome`；检测夹具计数更正；`audit/README.md` 补 `mkdir`。
- **真实浏览器 JA3 基线**：`detection/network/browser_baseline.json` 换成 2026-12-23 本机抓到的
  Chrome 159 / Edge 159 / Firefox 162 ClientHello 指纹；`verify_network.py` 新增重复签名 id 校验、
  每条签名至少一个正例的覆盖率断言，以及基线三档非空断言。
- **会话保持 / 少重登**：新增 `session.py` 与 `portal_sessions` 表（schema v7），登录成功后的门户
  Cookie 经 `crypto.obfuscate` 加密落库、下次登录前装回；非 SRUN 门户在探活失败时也会带 Cookie
  复核会话（`portal.session_state`），门户说已认证就跳过重复登录；新增 `session_keepalive` /
  `session_keepalive_interval` 设置，后台在线时周期保活，门户说无会话只记 warning 不改在线状态。
- **离线原因分层与路径 MTU 探测**：新增 `diagnose.py` 与 `diagnose` 命令，把探活失败分为
  `no_ip` / `link_down` / `gateway_unreachable` / `dns_failure` / `portal_required` /
  `auth_session_expired` / `captive_unknown` / `probe_unreachable` / `unknown`；
  `--mtu` 用 RFC 1191 DF 位二分探测 576–1500（Windows `ping -f -l`，Linux `ping -M do -s`）。
- **插件扩展层**：新增 `plugins.py` 与 `plugins/` 目录，支持 `probe` / `login` / `notify` /
  `speedtest` 四类插件，`plugin.json` 清单 + `python -I` 子进程隔离 + 超时/输出上限；
  `probe` 与 `login` 已接入调用链，`plugin list` / `plugin run` 可手动调试；附 `notify_echo` 示例。
- **每日登录尝试硬上限**：新增 `login_attempts` 表（schema v6）与 `daily_login_limit` 设置
  （默认 60，0 关闭），达到上限后跳过登录并写 warning 事件，`--force-login` 可人工放行；
  `prune_login_attempts(keep_days=7)` 清理历史计数。
- **整合提示词对照文档**：`doc/差距分析与补齐-整合提示词.md`，逐模块列出已有实现、差距、补齐与回滚。

- **隐身与反检测层（`stealth.py`）**：全部出站请求统一走 `chrome` / `edge` / `firefox` /
  `random` 四档浏览器指纹（UA、`Accept-Language`、`sec-ch-ua`、`Sec-Fetch-*` 一致，
  `random` 在进程内固定档位）；Playwright 注入 locale / 时区 / 随机视口并抹除
  `navigator.webdriver`；监控循环等待加 ±15% 抖动；日志 / 事件统一脱敏（密码、
  `{MD5}`/`{SRBX1}` 密文、`passwd=`/`token=` 等键值、`Authorization`/`Cookie`、
  门户 URL 查询串，可选 IPv4/MAC，家目录路径替换为 `~`）；提供覆写后删除的
  `wipe_file()`。设置项 `stealth_profile` / `stealth_jitter_pct` / `stealth_redact` /
  `stealth_mask_network`，控制台「设置」同步，写入后立即生效。
- **Dr.COM 新版 ePortal 登录（`login_mode=drcom`）**：`loadConfig` 取一次性 `rcn` →
  `POST /eportal/portal/login`（JSONP），`ret_code=2`/"已经在线" 视为在线，错误原因
  映射为可读中文；取不到 `rcn` 自动退回旧式表单 `http`。`profiles/02-drcom.json`
  默认改为 `drcom`。
- **锐捷 ePortal 登录（`login_mode=ruijie`）**：从拦截页 `index.jsp?` 取 `queryString`
  （或读门户地址 / 附加字段 `queryString`）→ `InterFace.do?method=pageInfo` 换 RSA
  公钥 → 无填充 RSA(`明文>MAC`) 提交 `method=login`，`result == "success"` 判成功；
  取不到 `queryString` 自动退回 `http`。`profiles/06-ruijie.json` 默认改为 `ruijie`。
- **SRUN 学校变体参数**：附加字段支持 `info_prefix`（如 `SRBX2`）、`enc`、
  `os`、`name`、`double_stack`、`n`、`type`，`info` 前缀不再写死 `SRBX1`。
- **维护研究底稿 `doc/深度研究-隐身反检测与门户协议.md`**：汇总公开协议资料、来源链接与落地点。
- **隐身层检测工装 `detection/` 与威胁情报报告**：按 S1–S6 六阶段拆解隐身行为并映射 MITRE ATT&CK，提供 17 条 Sigma 规则、8 条归一化 HTTP 签名、Suricata 规则、beacon 间隔 CV 与 TLS JA3 分类；`verify_signatures.py` / `verify_network.py` 离线回放 90 条事件与 40 条请求夹具；报告见 `doc/威胁情报-隐身层技术拆解与检测特征.md`。
- **网络质量监控**：后台每 60 秒采样延迟 / 抖动 / 丢包 / DNS / 门户往返并折算 0–100 分
  （优 / 良 / 一般 / 差），连续低于阈值写告警事件并可按 `quality` 分类推送通知；
  新增 `quality` 命令、`/api/quality` 与 `/api/quality/sample`、`quality_samples` 表
  （schema v5），控制台新增「网络」页。设置项 `quality_enabled` / `quality_interval` /
  `quality_alert_score` / `quality_alert_after`。
- **网速体检、一键提速与并发测速**：新增 `tune`（只读体检 / `--fix` / `--fix --dns` /
  `--restore`）与 `speedtest` 命令，`/api/speed`、`/api/speed/test`、`/api/speed/fix`；
  可逆调整 TCP 自动调谐 / RSS / ECN / 时间戳 / 启发式 / RSC、TCP 拥塞控制算法（cubic）、
  网络节流、系统响应度、QoS 保留带宽、无线网卡节能与 DNS，并用多线程并发下载测下行吞吐
  （内置多候选源重试）。体检项由 10 项扩展到 13 项。
- **断线重连更激进**：监控默认间隔 60 秒 → **15 秒**，失败重试间隔 60 秒 → **5 秒**。

- **SRUN 协议直登在真实门户上实测通过**：`check --account <ID> --force-login` 绕过
  「探活已放行」的短路，在不拔网线的条件下走完 challenge → hmd5/info/chksum →
  srun_portal 全链，真门户返回 `E0000: Login is successful.` 并复检放行。
- **`bootstart install --mode task` 可以不留账户密码**：密码输入处直接回车即走
  S4U（`New-ScheduledTaskPrincipal -LogonType S4U`）注册，不在系统里保存密码，
  同样开机触发、无需登录；Web 控制台与菜单同步支持。本机实测 S4U 任务能解密
  DPAPI 保存的账号密码并完成 SRUN 直登。
- **`audit/` 通用防护能力审计工装**：一份技术类别模板 + 一份目标档案 → 执行检查 →
  落证据 → 出底稿；产品名/任务名/库路径全是占位符，换产品只换 `--target`。

## [2.2.1] - 2026-10-17

一轮以「中文 Windows 上到底判得对不对」为主线的修复。多数问题在英文系统上不会出现，
或者只在特定跳转/编码下才暴露，但都会让界面给出一句看起来正常、实际相反的结论。

### 修复

- **电源体检永远报「网卡没开魔术包唤醒」，`--fix` 也修不好**。PowerShell 5.1 的
  `ConvertTo-Json` 把 `Enabled/Disabled/Unsupported` 写成数字，比对永远不成立；现在
  在 PowerShell 里就先转成字符串，并且不再把根本管不了唤醒的虚拟网卡列成「可修」。
  同时修掉了中文系统上系统命令输出按 UTF-8 硬解、把中文提示变成乱码的问题
  （电源体检、网卡列表、netsh、快捷方式生成都有这个问题）。
- **网卡「媒体已断开」在中文 Windows 上识别不出来**，程序会把没插网线的网卡当成在线。
- **「以管理员身份重跑」少带 `/c`**：cmd.exe 只开一个空窗口、命令根本没执行，而菜单
  仍然报成功。现在会带上 `/c`，并按子进程的真实退出码报告成败。
- **Linux / macOS 系统级安装后服务写不了数据库**：安装步骤把 `/opt/campusnet` 留成
  root 所有，而服务以 `campusnet` 用户运行；现在安装时一并改属主，macOS 还会补建
  服务要用的用户组。
- **门户跳转后「是否真的联网」的校验会失效**。http 跳 https 之后原判断被降级成普通
  探活，网关的认证页也能被当成联网成功；现在跨跳转保留金丝雀语义。
- **GET 提交的门户表单会覆盖门户自带的查询参数**，部分网关因此认证失败；现在合并。
- **`access` 不带参数时误报「服务只监听本机」**，把人推去改一份没问题的启动参数。
- **控制台「初始化」请求没有超时**：后端半死不活时页面一直转圈；现在 10 秒超时并给出
  网络错误提示。
- **配对连续失败的计数上限判断晚了一步**，锁定前会多放行一次。
- **OPTIONS 请求不清请求体缓存**，keep-alive 下可被用来做请求走私（CL.0）；现在
  所有入口统一清理。
- **静态文件读失败返回的是 traceback**，浏览器拿到的是 500 页面而不是 JSON 错误。
- **规则目录里一个坏文件能让整份规则加载失败**：用户目录现在跳过坏文件，内置目录
  仍然严格要求。
- **关掉全部通知事件（空列表）会被当成「没配置」**，照样收到掉线/恢复两条。
- **`discover` 给出的一键建号命令粘不进任何 shell**：`<学号>`/`<密码>` 被当成输入
  重定向；现在按平台转义，URL 里带 `&` 也不会截断命令。
- **桌面快捷方式固定写到 `%USERPROFILE%\Desktop`**：开了 OneDrive「备份桌面」或
  中文 Linux（桌面目录叫「桌面」）时会落到一个看不见的目录；现在按系统实际设置定位。
- **安卓 APP**：IPv6 地址重建 URL 时丢方括号；离线页探到电脑恢复后不刷新；根页面按
  返回键无效；广播 socket 创建失败时给出能看懂的原因。
- **APK 改用固定签名**。CI 里配好 `ANDROID_KEYSTORE_*` 四个 secrets 后，各版本之间
  可以覆盖安装；没配时仍退回调试签名并在构建日志里告警。

### 其他

- `mobile.yml` 现在也会在 `power.py`（魔术包格式的源头）变动时运行。

## [2.2.0] - 2026-10-16

安卓 APP。补上的是原先那个目标的另一半：**电脑关着的时候，网页够不着它**——后端进程
要等开机后才跑起来，所以手机浏览器再顺手也叫不醒一台关机的机器，只有能直接往局域网
发广播的原生代码才行。控制台那半边完全复用，没有重写界面。

### 新增

- **安卓 APP**（`project/mobile/`）。装好后填一个地址（或扫控制台的配对码）即可。它比
  浏览器多出来的能力是唤醒：
  - 电脑关着/连不上时自动切到离线页，直接往局域网广播唤醒包，**不依赖后端在场**
  - 发完自动轮询，探到电脑起来了就跳回控制台
  - 连上控制台后自动把网卡 MAC 存到本地，此后电脑关着也能发
- **人在外面也能唤醒：请中转设备代发**。手机的广播出不了它所在的网络（连的是流量、
  或另一个 Wi-Fi），可以在 APP 设置里填一台常开设备（宿舍小主机、树莓派）的地址与
  令牌，请它代发。前提是那块网卡已在那台设备的控制台上登记过。这是 APP 里唯一带鉴权
  的调用，令牌只存手机本地。
- **唤醒不成功时，离线页会指向控制台的「开机准备」**。快速启动、网卡唤醒、BIOS 来电
  自启这些前置条件多半就是原因，面板会说明该去改哪一项。

### 修复

- **向导报的局域网地址可能是某个虚拟网卡**。机器上装着代理类工具（TUN 模式）时，原先
  按默认路由出口取地址，会拿到 `198.18.x.x` 这类虚拟地址，手机照它填必然连不上；现在
  改成枚举真实网卡。
- **开机准备报的广播地址未必落在你那台机器所在子网**。原先按本机第一个地址算，从别的
  网段打开控制台时会算错；现在按你访问时用的那个地址所在子网推算。
- **依赖锁文件的 `.lock` 后缀被当成敏感文件**，CI 的凭据检查会误报。

### 其他

- 移动端进 CI：`project/mobile/**` 变动时跑 `dart analyze` + `flutter test`；打 tag 时
  一并构建安卓安装包并挂进 Release 资产。APP 版本号取自同一个 tag，不再维护第二处。

## [2.1.2] - 2026-10-15

### 修复

- **编辑账号时看不出密码到底存没存**。控制台刻意不回显密码（`Account.public()` 里就没有
  `password` 这一项），后端只在收到非空密码时才覆盖、留空则保留原值——语义本来就是对的，
  但界面上「原密码还在」与「密码被清空了」长得一模一样：用户按提示留空保存、再打开一看
  还是个空框，会直接认定密码没保存，进而以为整条自动重连链路白配了。现在账号接口多回一个
  `has_password` 布尔（只有 true/false，不含任何密码内容），编辑框据此把状态讲清楚：
  有密码的账号标签不再标必填、占位提示写「已保存，留空则不修改」；没密码的写「这个账号
  还没有密码」；保存后的提示也明说是「密码已更新」还是「密码未变动」。

## [2.1.1] - 2026-10-15

第十一轮与第十二轮全项目审查的修复合集（第十一轮的改动此前只在 `main` 上，
没有单独发过版）。没有新功能，全部是判定正确性、安全边界与交付链路的修补。

### 安全

- **预检请求的正文不读，在前置代理上能做请求走私**：`OPTIONS` 是直接挂在处理器上的，
  绕过了统一读正文那一步。HTTP/1.1 默认长连接，留在 socket 缓冲区里的字节会被当成
  「下一个请求」——前面压一层反向代理复用到这条上游连接时，一个带正文的 `OPTIONS`
  就能塞进一条自己发不出的请求（CL.0）。现在预检照常返回 204，正文照读。
- **一个畸形令牌头就能让服务重置连接、把 traceback 刷满 stderr**：令牌比对用的是
  `hmac.compare_digest`，它对含非 ASCII 的字符串直接抛 `TypeError`，而 HTTP 头是按
  latin-1 解码的，一个高位字节就够了。鉴权门禁在统一的异常出口之外，异常逃出去就
  只剩连接重置——客户端连 401 都拿不到，而任何人都能反复触发。现在两边都编码成
  字节再比。
- **WAL 旁挂文件会以 `umask` 重建，同机其他用户读得到**：`-wal` / `-shm` 在最后一个
  连接干净关闭时会被 SQLite 删掉，下一次打开以 0644 重建——只在建库那一次收紧是
  不够的，而事件正文与设置就落在那里。现在每次建连接补一次收紧。

### 修复

- **门户原样回一个 200 登录页，被判成「已在线」**：探活只看状态码、不看正文。
  劫持页不回跳转直接返回 200 是很常见的一种，文案又恰好不在关键词表里（英文门户、
  新厂商门户），于是**用户以为连上了、实际没认证，监控也不会再重连**——
  「掉线报在线」是这个项目最不能出的错。现在按 RFC 8952 核验探针正文
  （内置的 `connecttest.txt` 应回 `Microsoft Connect Test`，`generate_204` 本就该没有
  正文），对不上就判未放行并走重连。只对内置探针生效：用户自定义的探测地址期望
  是什么正文我们并不知道，不拿这张表去卡。
- **门户的成功跳转被判成失败**：不跟随重定向，但判「是否仍停留在登录页」时用的
  是提交地址而不是响应头里的 `Location`——而登录表单的 action 多半就含
  `login` / `portal`，一次正常的成功跳转被判成失败，白跑一轮重连。现在优先看 `Location`。
- **`result=1` 的判定边界（前后端两份实现一起改）**：裸子串会命中 `result=10` /
  `result=12`，那两个是失败；而只写「前面不是标识符字符」又会命中页面里
  `obj.result=0` 这类内联 JS，把一次成功登录判成失败。现在两份实现都只认 `result=`
  出现在查询串或 JSON 形态里。
- **没发过「掉线」也会收到「已恢复在线」**：判据原来是「失败计数大于 0」，于是
  阈值设成 3 时，「第 1 轮失败、第 2 轮恢复」会发出一条用户从没收到过前情的恢复
  通知；链路每两轮抖动一次就无限重复发，正是通知模块要避免的那种轰炸。现在只有
  真发出去过「掉线」才配发「恢复在线」。
- **容器重建后账号密码全部解不开**：加密密钥默认落在 `~/.campusnet_obf.key`，而这个
  位置不在挂载卷里——数据库还在，却没有东西能解开它，与 README 承诺的「挂一个卷
  就带得走」正好相反。镜像现在把密钥文件指进 `database/` 卷里。
- **端口冲突的「人话提示」自己会崩**：查占用者要读 `netstat` 的输出，而它走的是控制台
  代码页（中文 Windows 上是 GBK）。Python 处于 UTF-8 模式（本项目的 Dockerfile 就设了
  `PYTHONUTF8=1`）时两者对不上，解码失败让输出变成 `None`，紧接着取行就抛
  `AttributeError`——本意是告诉用户「端口被谁占了」，结果是一个看不懂的崩溃。
  现在按字节取回再宽松解码，判定只用得上其中的 ASCII 部分。
- **`install.sh` 在最小化系统上 clone 不出来**：默认安装目录的父目录
  （`~/.local/share`）不一定存在，而 `git clone` 只建目标目录本身，直接报
  "could not create leading directories"。归档兜底那条路本来就有 `mkdir -p`，
  现在 git 那条路也有。
- **扩展探活基本看不到重定向**：`redirect: 'manual'` 下跨域重定向拿到的是
  `opaqueredirect`（状态码恒为 0、响应头全空），而判定认的是 301/302——那条分支永远
  不成立，「未放行：被重定向到门户」这个最有用的判据被降级成一句 `HTTP 0`。现在认
  `resp.type`。扩展设置页的「测试探测」按钮同理（见下）。
- **扩展登录读响应体时没有超时保护**：半开连接下「响应头到了、正文卡住」很常见，而那时
  `fetch` 早已返回、超时定时器也已经清掉，这一段谁也不会中止它，界面上就是「点了没反应」。
  现在正文读取留在超时窗口之内。
- **监控线程的几处「静默死掉」与「再也起不来」**：凭据错误冷却原来进去就出不来——
  界面上那句提示写着「改对密码请更新账号」，而改完密码仍在冷却里干等，提示说了不算，
  现在改账号即解冷却；写事件失败会把监控循环本身带走（磁盘满、库被锁时，
  「处理异常」这一步反而抛出第二个异常），现在留痕失败只放弃留痕；启停并发进来时
  会各起一个循环线程，现在这两步是原子的。
- **请求行与请求头没有读超时**：只发了半截请求行或请求头的连接可以把线程一直占住
  （slowloris），而服务是每连接一线程的。现在读请求行与请求头都有上限。

### 人机交互

- **控制台的账号表每 10 秒整块重建，正在点的那颗按钮会消失**：常态轮询无条件重写
  `innerHTML`，用户悬停、或已经按下鼠标的节点在 `mousedown` 与 `mouseup` 之间被换成
  新的，那一次点击就凭空消失了。现在结构没变就只刷新相对时间，不重建 DOM。
- **扩展设置页：改完间隔、保存成功、界面也显示新值，实际仍按旧周期跑**：检测闹钟的
  `periodInMinutes` 在创建那一刻就定死了，而它原来只在启用/停用监控时才重建。现在每次
  保存都先清再建。顺带：间隔填 0.25 会被夹到 `chrome.alarms` 的 0.5 下限并把夹过的值
  写回输入框（`type=number` 的 `min` 只参与表单校验，拦不住手输）。
- **扩展设置页「测试探测」在未放行时只显示「HTTP 0」**：扩展页 origin 下跨域 +
  `redirect: 'manual'` 拿到的是 `opaqueredirect`，状态码恒为 0、响应头全空，原来两条
  分支一条都不命中，让人以为是探测本身出错——而「被重定向」正是未放行的表现。
  现在明确显示「未放行（被重定向到门户，读不到跳转目标）」。
- **控制台的接口超时没盖住读响应体、切回设置页会吞掉未保存的修改、同名提示会被静默
  吞掉**：超时只包了「发出请求到收到响应头」，半开连接下正文卡住时那个 `await` 没有
  任何保护，而 10 秒一次的轮询会一轮轮往上叠；设置页有未保存的修改时切回来会被服务端
  的值直接覆盖；同一条提示反复出现时旧的记录与定时器一直留着，于是命中「已存在」分支
  去更新一个已经不在文档里的节点，屏幕上一片安静。三处都收口了。

### 工程与分发

- **tag 与代码里的版本号没人对齐**：发版流程是先改 `__version__` 再推同名 tag，
  两处手工同步，漏改哪一处都不会报错——包名、二进制名、Release 标题全跟 tag 走，
  而 `--version` 打出来的是代码里那个。发布前校验现在会拦住不一致。
- **仓库里钉换行的规则漏了两个会被执行的文本文件**：`utils/pre-commit` 是要被 `cp`
  到 `.git/hooks/` 直接跑的，带 CR 的 shebang 在 Linux/macOS 与 WSL 上根本不会执行，
  而它唯一的职责正是拦敏感串；`Dockerfile` 靠行尾的 `\` 续行，`\` 后面多一个 CR 会让
  构建在第一条 `RUN` 就失败。两个文件现在也钉成 LF。
- **发布流水线的工作流级权限与缺的超时**：顶层只留读权限，写权限下沉到真正要写的
  两个作业（推镜像、建 Release）；四个作业各补了超时，免得一格挂住就把整轮拖到
  GitHub 的 6 小时上限。
- README 里「在命令末尾加 `--dry-run` 预演」的写法是错的，管道进 `sh` 时它会被当成
  脚本文件名。改成 `| sh -s -- --dry-run`。

## [2.1.0] - 2026-10-14

### 安全

- **去掉前导斜杠的请求地址能跳过鉴权**：路由匹配用的是去掉首尾斜杠后的路径，而鉴权
  门禁判断的是「路径是否以 `/api/` 开头」。HTTP 规范要求请求行里的地址以 `/` 开头，
  但 Python 标准库的解析不校验这一点，于是 `GET api/settings` 这种写法照样命中路由、
  却绕开全部门禁——鉴权与 Host 回环校验一起跳过。把控制台绑到 `0.0.0.0` 给手机用时
  （README 里写明地址的做法），**同一局域网内任何设备不带令牌就能读走设置页里的
  通知 Webhook 密钥、列出全部账号、直接下发关机**。现在进入分发前先把地址补成绝对
  路径，五种写法（`api/x`、`/api/x`、`//api/x` 等）一律走同一道门。回归用例覆盖，
  并带一条「同样这条缺斜杠的地址带上真令牌应当正常返回」的对照。
- **跨站页面能借着 GET 让本机干活**：`/api/probe`、`/api/discover`、`/api/detect-portal`
  会去扫网段、连端口，`/api/doctor/power` 会跑 `powercfg` / PowerShell。它们都是 GET，
  而跨站校验原来只挡写请求——`<img src="http://127.0.0.1:2268/api/discover">` 就能触发，
  页面拿不到响应（同源策略挡着，这里也不发 CORS 头），**但它不需要拿到响应也能驱动
  本机做事**，这就是「盲打 CSRF」。现在 GET 与写请求走同一道校验，只放行没有副作用的
  探活与状态接口（`/healthz`、`/api/health`、`/api/auth/status`）——Docker 的
  HEALTHCHECK、扩展的存活探测、控制台启动前的「服务起来了没」都要走它们，
  而扩展的 fetch 还会带上跨站标记，一刀切会把这三条正常链路一起挡掉。
- **本地数据库文件按 `umask` 建，同机其他用户读得到**：库里存着账号密码（加密后）与
  通知 Webhook 的密钥，而加密密钥文件本来就是以 0600 建的，库却一直敞着。Linux / macOS
  上现在建库即收紧到 0600，连 WAL 模式的 `-wal` / `-shm` 旁挂文件一起（正文会落在那里）。

### 修复

- **掉线通知发不出去时会被记成「已发送」，且再不重试**：通知出口在真正发送**之前**
  就把账号记进「已提醒过」的集合，而发送结果被直接丢弃。Webhook 恰好不可达的那一轮
  过后，每一轮都在这个集合上短路——**这条掉线通知永远补不上，事件日志里却写着
  「已发送连续失败通知」**。日志和现实说的不是一回事，正是「人不在机器旁边」时最
  不该发生的。现在等真发出去了才落这笔账；失败时不再记成已发送，下一轮继续补，
  webhook 恢复后通知能自己送达。「只在达阈值时提醒一次、不反复轰炸」的行为不变。
- **门户失败了却被当成「已在线」**：判定「账号已在线」原来收了一个裸的「在线」子串，
  凡是正文里带「在线客服」「当前在线人数」「在线时长」的页面都会被判成已在线；而且
  这条判定排在密码错误**之前**，`already_online` 又被当作成功——**被盖住的那次密码
  错误不会进入「凭据错误」冷却，程序就拿着错密码一轮轮重登，有锁号风险**。现在只认
  「已在线 / 已经在线 / already online / 请勿重复登录」这类完整措辞，并把这条判定挪到
  密码错误、账号被拒两条之后（仍排在通用失败标记之前，Dr.COM 的已在线应答可能就长
  成 `{"result":0,"msg":"您已在线"}`）。
- **照 `packaging/` 里的步骤装完，系统级服务起不来**：systemd 单元与 LaunchDaemon
  的启动命令默认写的是冻结单文件 `/opt/campusnet/campusnet`，而**同一份文件里的安装
  步骤只有 `cp -r project utils database`**——仓库里根本没有这个构建产物，也没有任何
  一步会生成它。注释里另给了一行替代写法不解决问题：默认那行才是用户会照着用的。
  现在默认改成跑安装目录里的 `utils/run.py`（冻结版作为替代写法留在注释里），并补了
  一条测试：启动命令引用的文件必须在仓库里真实存在、且落在安装步骤会拷过去的目录下。
- **`install.sh` 每次普通安装都往 stderr 吐一行 `[: : integer expected`**：`DRY_RUN`
  只在 `--dry-run` 分支里赋值、没有默认值，而三处都在拿它做整数比较。`--dry-run` 自己
  那条路反而是好的，所以只有真正安装的人会看到。
- **Windows 上 clone 出来的 `.sh` 是 CRLF**：`.gitattributes` 只钉了 `*.bat` / `*.cmd`
  和 `packaging/` 下的两个配置，漏了 `*.sh`——而 `install.sh`、`utils/start.sh` 是要在
  Linux/macOS 上被 `sh` 直接执行的。现在补 `*.sh text eol=lf`。
- **探活碰到坏的压缩流会假报异常**：解压那段的兜底只写了 `except OSError`，而 deflate
  数据坏掉抛的是 `zlib.error`、gzip 流被截断抛 `EOFError`，两个都不是 `OSError` 子类
  （`gzip.BadGzipFile` 才是）。它们会穿过兜底，把一次「解压失败就按原文解码」的小状况
  升级成整次探活判成异常。现在三种都收。
- **扩展每轮都在弹「已掉线」**：MV3 的 service worker 空闲约 30 秒就被回收，模块级状态
  回到初值（`online: null`）。闹钟回调直接读 `state.online` 判断「是不是刚刚掉线」，
  读到的是 `null`，而 `null !== false` 恒成立——**只要当前是掉线，每一轮闹钟都再弹一次
  通知**，「只在首次掉线时通知」整个失效，用户被反复轰炸。现在先 `await load()` 把
  持久化状态读回来再判。顺带删掉一个只写不读的 `state.notified`（它让人以为去重靠它）。
- **扩展侧的登录结果判定与后端对不齐**：`{"result":10}` / `{"result":12}` 这类失败应答
  因为裸子串 `"result":1` 被判成**成功**（用户以为连上了，其实没有）；`{"result":-1}`
  掉进 2xx 兜底同样判成功；同一条响应里既写着密码错误又写着「已在线」时先命中「已在线」，
  于是密码错了却被告知「账号已在线」，永远连不上还查不出原因。现在扩展这张判定表与后端
  `portal.classify_response` 对齐：成功标记带边界，凭据被拒排在「已在线」之前。
- **本地服务里一个启用的账号都没有时，界面显示成「掉线」**：判定写的是
  `results.length > 0 && every(...)`，空列表时恒为 `false`，日志还写着「交给本地服务：
  已处理这一轮检测」。现在明说「本地服务里没有启用的账号，本轮未做认证」。
- **一个账号配置坏掉会让整轮检测中断**：逐个账号检测时没有兜底，某个账号抛异常会一路
  穿回监控循环，**那一轮剩下的账号一个都不检测**。现在这个账号按「本轮未知」单独记一条
  错误事件，其余账号照常。
- **探活没给出结论的那一轮被算进「连续失败」**：门户会话还在、只是这一次探活没放行时，
  这一轮会被计成掉线并推进掉线通知的计数，把「不知道」当成「掉线」记账。现在这种
  「未知」既不计数也不清零，保持原样等下一轮的真结论。
- **恢复通知发不出去之后不再补发**：与上面那条掉线通知同源的问题——恢复方向也在真正
  发送之前就把账清了。现在两个方向都是等发出去了才落账，失败则下一轮继续补。
- **监控重试退避期间停不下来**：重试等待用的是裸 `time.sleep`，`stop()` 要等退避跑完
  才生效。现在换成可中断的等待，停就在下一次等待上立刻结束。
- **扩展自动更新一次就清空一次事件日志**：`onInstalled` 原来不分 `reason` 一律清空，
  每次版本更新都会抹掉用户攒下的日志——而那正是「刚才为什么断的」唯一现场，用户还没做
  任何操作。现在只在真正的首次安装时清。
- **门户发现固定按 UTF-8 解码页面**：要对付的恰恰是 GBK / GB2312 的老门户，中文标签
  整片变成替换字符，厂商关键词、标题、验证码文案全都落空，发现流程对这类门户等于全程
  瞎着走。现在与抓取、探活两条路径统一走字符集嗅探（HTTP 头 → `<meta charset>` →
  试解码）。
- **控制台保存设置时，检测周期 / 无头 / 开机自启三项没有落库**：保存只发了热更新那一步，
  服务重启后这三项又回到旧值。现在保存时一并写进设置。
- **菜单里注册开机自启用的是写死的端口**：与 `paths.API_PORT`（认 `CAMPUSNET_API_PORT`）
  脱钩，改过端口的用户会被注册出一份指向 2268 的自启动项，开机后连不上自己。
- **并发调用会造出两个监控**：`MonitorManager.ensure` 在「判空 + 新建」之间没有加锁，
  两个线程同时进来会各建一个，后一个被丢掉但已经在跑。现在这一段加锁。

### 人机交互

- **手机上复制配对链接，粘出来是空的**：`navigator.clipboard` 只在 https / localhost
  下存在，手机用 `http://192.168.x.x:2268` 打开控制台时它是 `undefined`；原来的
  可选链会静默跳过写入，而后面的提示照样报「已复制」。扫码配对正是手机的主路径，
  卡在这里就完全走不下去。现在区分「当前地址不支持」与「写入失败」，并指引长按复制。
- **连点会真的发两次**：关机 / 重启、添加账号、添加唤醒计划、添加设备、保存设置、
  手动登录这些按钮在请求在途时不禁用，而手机上连点是常态——电源指令会下发两条，
  「添加账号」会建出两条同名记录。现在在途期间锁住触发按钮（关机 / 重启连首屏与
  电源页两个入口一起锁），跑完无论成败都解开。
- **窄屏下唤醒计划表的「操作」列整列点不到**：`.panel` 是 `overflow:hidden`，表里的
  MAC / 时间表 / 时间戳又都是 `nowrap`，375px 宽度下最右边的「删除」被裁在框外。
  改为让这几张表自己横向滚动，顶栏允许换行，行内按钮加高到 38px。
- **控制台把「连不上服务」读成「已认证」**：`/api/auth/status` 返回 500 或非 JSON
  （例如服务还在启动）时，原来那个 `.catch` 会兜出「不需要令牌且已认证」，于是令牌框
  不弹、直接进主界面，接着每次轮询都 401 反复触发弹窗。现在非 2xx 直接抛出，落到
  外层的「无法连接服务」提示。
- **加载失败只留一条 3.8 秒就消失的提示**：账号表与事件表在首次进入或短暂掉线时是
  空白，用户分不清「没有数据」还是「没加载到」。现在失败时补一行占位，但只在还没有
  内容时补——10 秒一次的常态轮询偶发失败，不该把已经渲染出来的列表抹掉。
- **扩展弹窗（`popup.html`）同样的毛病**：后台是 service worker，被回收时
  `sendMessage` 会 resolve `undefined` 而不是抛错，原代码直接取 `resp.settings`
  就是 TypeError，界面毫无反应；切换监控失败也会被显示成「监控已关闭」，与实际相反。
  现在统一判 `ok` 并说明原因，用户主动触发的提示也不再被 4 秒一次的轮询立刻覆盖。
  设置页保存时校验门户地址是 `http://` / `https://`（留空仍允许，那是「只探活、
  登录交给本地服务」的正常用法，后端也只收这两种 scheme）。
- 可访问性：toast 容器补 `role="status"` / `aria-live`，标签页补 `tablist` / `tab`
  与 `aria-selected`，弹窗补 `role="dialog"` / `aria-modal`。
- **顶栏状态点说的是「网络通不通」，不再是「监控开没开」**：手机打开控制台最想知道的
  是网络在不在，而监控开没开降级到右侧文字。新增「连不上服务」这一态（灰点，不用红——
  红已经给了「掉线」，两者该修的东西不一样），并显示「最后连上 14:03」，用来判断电脑
  是不是早就关了。服务不可达时账号表补一行「确认电脑已开机、程序正在运行」。
- **账号行只看得到状态、看不出新鲜度**：状态列下面补一行小字，「检测于 3 分钟前」；
  已掉线的账号改显「上次在线 2 小时前」，比一句永远的「掉线」更能说明问题。
- **事件页没法只看错误**：加级别下拉（全部 / 仅错误 / 仅警告 / 仅信息）。接口只认
  `account_id` 和 `limit`，级别只能前端筛，因此筛选时把 `limit` 抬到 2000——
  否则最近 200 条里可能一条 error 都没有。连切筛选时用请求序号丢弃过期响应，
  慢服务下不会有旧结果盖掉新结果。
- **设置页保存会顺手把监控启起来**：原来无条件发 `/api/monitor/start`，用户只想改个
  间隔也等于被开了监控。现在按当前状态决定——没在跑就只保存，并说明新间隔要等启动后
  才生效。
- 电源体检（`powercfg` / PowerShell，秒级）每次切到电源页都重跑，来回切就来回跑。
  结果改为缓存，手动点「重新体检」才刷新。
- **设置页的「渠道 Key」永远显示**：`label{display:block}` 是作者样式，一律压过浏览器
  自带的 `[hidden]{display:none}`（这里比的是样式来源，不是优先级），于是
  `#notifyKeyLabel` / `#notifyUrlLabel` 上的 `hidden` 切换完全不起作用——不选 bark 也
  一直显示 Key 输入框，反过来选 bark 时 Webhook 地址也照显示。补一条
  `label[hidden]{display:none}`。
- **电源体检失败后，面板永远停在「体检中…」**：`runPowerPrep` 的 catch 只弹一个几秒
  就消失的 toast，不碰结果面板，用户分不清是还在跑还是已经挂了。现在第一个请求就失败
  时把错误写进面板；已经渲染出结果之后再失败（例如「一键修复」那一步）不擦掉结果，
  只弹提示。
- **扩展的登录与检测请求没有超时**：校园门户或本地服务卡住（半开连接、服务挂起）时，
  没有 `signal` 的 `fetch` 会一直悬着，service worker 也跟着什么都不做，用户看到的是
  「点了没反应」。现在四处请求都有超时，登录超时给出的是人话而不是
  `The operation was aborted.`。

### 多端入口

- **主菜单里选「启动服务」，服务已经在跑时整个窗口会直接关掉**：`serve` 撞上「已有
  实例运行」是 `raise SystemExit(1)`，菜单没接住，退出码穿透到进程——双击桌面快捷
  方式进来的 cmd 窗口一闪而过，用户连那句「已有实例运行（持有者 PID xxxx）」都来不及
  看，只会觉得「点了没反应」。现在接住并如实回报；退出码 2（本项目里的「用户取消」）
  不当作失败念一句。
- **主菜单一进来不告诉你现在什么情况**：十几个功能一字排开，账号几个、启用几个、
  最近什么时候检测过、服务在不在跑，都得先翻「自检报告」才知道。现在首屏先给一行
  现状；读库失败、端口探不通就省略对应那一段，不因为报状态失败而让菜单起不来。
- **手机怎么把它当成 App 用，没人说过**：`manifest.webmanifest`、service worker、
  图标其实早已就位，但既不在 `access` 的输出里，控制台也不提示。现在控制台在触屏
  设备上显示一条「添加到主屏幕」——浏览器给了安装事件就带「安装」按钮，没给
  （iOS Safari 只能走分享菜单）就退化成一句指路文案；点过「不再提示」或已经装过
  就不再出现。桌面端不提示，那边有书签和扩展，弹这个纯属碍事。
- `access` 的输出补上手机端建议（Tailscale + 远程桌面客户端）与「添加到主屏幕」
  一行；主菜单另加一条**远程接入向导**，把三步走单独做成一个入口。没有把 `--guide`
  并进「查看多端访问」：向导会拿掉令牌那一行，而令牌正是手机首次登录要用的。

### 开机自启

- **主菜单里的「注册开机自启」，在 Linux 和 macOS 上从来没能用过**：这一项写死了
  Windows 的计划任务模式——先问一次 Windows 账户密码，再按 `mode="task"` 装，
  必然停在「计划任务模式目前只支持 Windows」。现在按平台选载体：Windows 仍用计划
  任务（那台机器上「无需登录」只有这一条路），另外两个平台用各自的用户级载体。
- **「已注册开机自启动」这句话看不出是「开机就连接」还是「登录后才连接」**：启动
  文件夹、systemd 用户单元、LaunchAgent、XDG autostart 都是登录后语义，而 `install`
  只报「已注册开机自启动」——重启后停在登录界面的用户会以为已经连上了。现在三个
  平台的 `install` / `status` / `verify` 口径统一，都点明「登录后才会拉起」，并各自
  指出去 `packaging/` 装系统级单元（需 root）才是「无需登录」的正解。macOS 尤其突出：
  `status` 原来与 `verify` 的说法互相矛盾。
- 菜单副标题跟着动作走：「注册开机自启」在非 Windows 上不再承诺「无需登录（需要
  管理员）」，改为说明登录后语义与系统级单元这条替代路径。
- 命令行 `bootstart install` 去掉了一条指向 linger 的提示——用户会话自启动本身不
  要求 linger，这与 README 和项目设计都是相反的。装成功后打印载体语义说明；
  `--mode task` 只在 Windows 上才先要密码，免得 Linux 用户对着「Windows 账户密码」
  输一遍才被告知不支持。
- **控制台的「开机自启动」说明与按钮实际做的事对不上**：那段文字写着「点「开启」注册
  计划任务、会弹一次 UAC 并要你输入当前 Windows 账户密码」——而按钮调的是默认载体
  （Windows 启动文件夹 / systemd 用户单元 / LaunchAgent），既不弹 UAC 也不要密码。
  现在照实说明，并把「通电就自动连」的两条路指出来。
- 控制台补上「免登录启动」入口（仅 Windows 显示）：浏览器里输一次当前账户密码即可
  POST `mode=task` 注册计划任务。这条以前只有在装好 Python 的本机上跑菜单或命令行
  才能走，现在远程打开控制台也能做。密码只交给任务计划程序保存一次，不落库、不进
  事件日志，与既有的 `POST /api/accounts` 同一条口径；输入框在请求结束（无论成败）
  后立即清空。
- `/api/bootstart/install` 接受 `mode`（`auto` / `task`）与 `password`，并校验：
  非这两个值、`password` 不是字符串、以及非 Windows 上传 `mode=task`，都返回 400。
  注册结果写进事件时会带上模式（`开机自启动安装请求（task）-> …`），便于日后区分
  是哪条路留下的记录。
- **控制台注册失败时不显示原因**：失败后先弹一次 toast，随即被状态刷新覆盖，页面上
  只剩下「未安装开机自启动」——而后端返回的那句话（说明需要管理员权限、并指出去哪
  里注册）是用户唯一能拿到的指路，却被吃掉了。现在先刷新状态、再写错误原文，
  让它留在页面上。
- **注册失败时的指路指向两个不存在的快捷方式**：`bootstart install --mode task` 被
  系统拒绝时会说「请右键桌面上的『校园网自连（以管理员身份）』快捷方式」，电源体检的
  「管理员权限」一项也说「用『自我提权』快捷方式」——桌面从来没有过这两样东西
  （`shortcut` 只生成一个「校园网自连」入口，提权是菜单在失败时当场问一句要不要弹
  UAC）。照着这句话做只会找不到东西。现在改指真实路径：双击桌面「校园网自连」进菜单
  选对应项，菜单会主动提出提权重试；需要命令行时给出的是管理员 PowerShell 里那条。
- 首次配置报告（`setup`）的「下一步」原来在三个平台上共用一句话：「选『注册开机
  自启』，同意 UAC 并输入密码 → 通电就会自动认证，不需要任何人登录」。Linux / macOS
  上既没有 UAC 也没有密码，做完也不是「不需要任何人登录」。现在按平台给对应的一步。

### 工程与分发

- **发布流水线一个超时都没写**：测试矩阵里一格挂住就会把整轮拖到 GitHub 的 6 小时
  上限，四个作业现在各给了上限（校验 30 分钟、单文件 30 分钟、镜像 45 分钟、发布 15 分钟）。
- **发布前的敏感串检查漏了一批「确实会发出去」的文件**：`install.sh`、`install.ps1`、
  `install.bat`、`Dockerfile`、`docker-compose*.yml`、`packaging/` 整个目录、更新日志
  等等都不在扫描范围内——漏掉一个就等于给它开一个绕过检查的后门。现在扫描面按发布
  流水线实际收进包的文件逐条对齐，并且回归用例会拿真实仓库跑一遍。
- **本机跑发布会把私有敏感标识清单打进包**：`cp -r utils` 不受 `.gitignore` 约束，
  而那份清单本身记的就是校内地址与 SSID。现在打包前删掉（CI 上它本来就不存在，
  这一条是给本机跑发布的路径补的）。

### 文档

- README 说「两份服务文件……文件末尾给了最小化的 polkit 规则」——实际只有 Linux 那份
  （`packaging/campusnet.service`）有，macOS 走的是 `shutdown` / `osascript`，与 polkit
  无关。措辞改成只说 Linux 那份，并把「为什么需要」补上：非 root 执行
  `systemctl poweroff|reboot` 会被 polkit 拦下。
- 403 的两处提示跟着这轮改动改了措辞：原来写的是「写操作不接受跨来源请求」，
  而现在有副作用的 GET 走同一道校验，这句话对不上事实了；
  `CAMPUSNET_TRUST_PROXY` 那条提示末尾补了一句代价——开了它等于放弃「请求确实发向
  本机」这个信任锚，得由反向代理那一层自己负责鉴权。
- SECURITY.md 补上这轮定下的两条边界：有副作用的 GET 与写请求同门（连同放行的三条
  探活/状态接口一起写清），以及数据库文件的 0600 只收紧、不阻断启动——所以「库是 0600」
  不能当已保证的事实。

### 内部

- **Linux 上必然失败的 1 条用例**（`test_menu.py`）：它没注入平台，Linux 上走的是
  「默认载体」那条分支（`mode="auto"`），压根不会去读密码，于是不是返回 2 而是 0。
  开发机是 Windows、走的是另一条分支，所以本地一直全绿——CI 上三个 Linux 版本各
  `1 failed, 1239 passed`。现在按同文件其它用例的既有写法注入平台并替掉真正执行安装
  的那一步，顺带避免用例往 `~/.config/systemd/user/` 写单元文件。
- 发布前的敏感串检查扩大扫描面后，本机私有的那份标识清单不再套在**更新日志**上：
  更新日志按惯例要写「适配了哪个门户」，校名是它绕不开的正文，而且早已随公开 git 历史
  与历次发布包出去——清单里那条裸校名正则对它永久报警、又永远修不掉，而一条修不掉的
  告警最后只会被绕过，比不检查更糟。只豁免私有清单这一层，明文凭据、学号、手机号的
  检查在更新日志上照旧生效。

## [2.0.2] - 2026-10-14

内容与 `v2.0.1` 相同，只是重新发了一次：v2.0.1 的 tag 推上去后，发布流水线在
「收集分发文件」这一步就红了——README 相对链接的校验从「只查 `doc/`」放宽到
「所有相对路径」，当场指出 `SECURITY.md` 从未进包。tag 触发的 run 用的是该 tag
提交处的 workflow 文件，既有 tag 上的这个洞补不了，所以补好打包清单后顺延版本号
重发。下面即 v2.0.1 本该发布的条目。

一次全项目体检后的加固：三处安全口子、若干只在特定环境下才现形的行为 bug，
以及分发与安装链路上几处已经断掉的东西。

### 安全

- **门户探测与发现只接受 http/https**：`probe` 与 `discover` 的地址参数是外部可控的，
  而 urllib 默认挂着 FileHandler，喂一个 `file://` 进来会把本地文件当门户页读出来
  （探测结果里的正文就是页面开头一段）。非 http/https 一律拒掉，发现流程退回默认探活地址。
- **配对码防猜解**：以前只有「码存在但过期」才累计失败次数，猜一个不存在的码不算数——
  而这正是暴力猜解走的那条路。现在同一个来源猜错也计数（5 分钟窗口内到限即 429）；
  同一个码被两个请求同时领，也只有第一个能成功。
- **加密密钥文件以 0600 直接建出**：原来是先按 umask（通常 0644）落盘再 chmod，
  这中间同机其他用户能读到这把钥匙，而它解开库里所有账号密码。
- **防 DNS 重绑定**：免令牌模式（服务绑回环）下 `/api/` 现在要求 Host 指向回环地址。
  以前只校验 Origin，而攻击者把自有域名解析到 `127.0.0.1` 时，浏览器认为「页面」与
  「被访问的服务」同源、Origin 与 Host 天然相等，该页面即可读走 `/api/settings`
  里的 webhook 密钥、直接调用 `/api/power/off`。**在服务前面放反向代理（含
  Tailscale Serve 这类会把 Host 换成外部域名的入口）的人需要设
  `CAMPUSNET_TRUST_PROXY=1`**，否则会收到 403；那一层要自己负责鉴权。

### 修复

- **windows 上必然失败的 4 条用例**：种子地址是回环（`127.0.0.1`）时会被当成
  「DNS 劫持」，凭空多扫一个 `http://127.0.0.1/`，用例红绿于是取决于那台机器上
  80 端口有没有人应答（Windows runner 上有系统服务占着）。回环与 IP 字面量不再参与劫持判定。
- **唤醒计划一天可能发两次**：判断「今天发过没有」从按时刻改成按日期，
  时钟被 NTP 或手动回拨到触发点之前时不再重复发 WOL。
- **锁文件写错人**：抢锁失败的实例会把持有者的 PID 抹掉，导致诊断指错人、
  锁文件残留在盘上；现在拿到锁之后才写 PID。
- **网卡名带单引号会让关机前置准备静默失败**：拼 PowerShell 命令前先按 PS 规则转义。
- **`powercfg` 只认中文输出**：换成中英双语匹配，英文版 Windows 上不再读不到交流电源设置。
- **唤醒端口越界时错误看不懂**：`port` 不在 1-65535 时直接给出明确错误，
  而不是让 `OverflowError` 冒到调用方、计划里只留一条 warning。
- **设置项类型往返丢失**：字符串恰好是合法 JSON（`"123"` / `"true"` / `"null"`）
  读回来会变成 int / bool / None，现在统一按字符串存。
- **一条坏设置能让服务再也起不来**：`PUT /api/settings` 不校验类型，写进一个
  `{"interval": "abc"}` 就会落库，之后每次启动都在 `int()` 上抛异常——重启也一样，
  只能手改数据库。现在写入按白名单校验类型（写错报 400，且整批校验通过才落库），
  读取侧也兜住库里已有的脏值。
- **`power prep --fix` 在没有终端时崩栈**：双击快捷方式、计划任务或 stdin 被重定向时，
  那句确认读不到输入会抛 `EOFError`（Ctrl-C 则是 `KeyboardInterrupt`），整条调用栈
  直接冒到用户面前。现在按「取消」处理并明确说没做任何修改——读不到确认就等于没确认，
  绝不会顺手改注册表或 `powercfg`。
- **电源体检虚报「可自动修复」**：PowerShell 的 NetAdapter 模块不可用时，网卡唤醒那项
  标着可修，但它自己也写着「请手动…」，`--fix` 会落回同一条分支、什么也改不了。
  控制台的确认框和命令行的「将尝试自动修复」都据此把它算进待修清单，用户确认一圈
  却什么都没发生。
- **接口参数不再能拖垮服务**：`timeout` / `limit` / `port` 夹到合理区间，
  越界端口报 400 而不是 500，免得一个超长请求占住一条连接。

### 人机交互

- **双击 `install.bat` 什么都不会发生**：两个 Windows 批处理脚本一直是 LF 换行 + 中文，
  而 `cmd.exe` 是按字节解析批处理的——中文按 GBK 读会多出半个字节，把行尾换行一起吃掉，
  于是整段 `for` / `if` 块错位，脚本只刷一串「不是内部或外部命令」就结束。
  README 里让新用户双击的第一个入口因此完全没起作用。现在两个脚本按批处理的规矩落盘
  （`install.bat` 存为 GBK + CRLF，`utils/start.bat` 改为纯 ASCII + CRLF），
  并加 `.gitattributes` 强制 `*.bat` / `*.cmd` 一律以 CRLF 检出，免得在 Linux 上
  打包时又退回 LF。
- **`install.bat` 只认 `python` 命令**：装了 Python 却没勾「Add python.exe to PATH」的
  机器上会被判成「没装 Python」。现在与 `install.ps1` 用同一套探测顺序（`py` 启动器 →
  `python` → `python3`），并用 `sys.version_info` 真正校验 3.10+，而不是只看命令在不在。
- **`utils/start.bat` 的失败提示指错方向**：端口 2268 被占（多半是本程序已经在跑）时，
  它让用户去装 `playwright`，而运行本体根本不依赖任何第三方包。现在按可能性排序说明
  真实原因，并给出 `doctor` 与换端口的命令。
- **菜单里选中「远程关机」就当场关机**：`power off` 的 `--delay` 默认是 0，按错一个
  数字人就关机了，而「人不在机器旁边」恰恰是这个功能的使用场景。现在执行前先确认，
  并说明关机后要靠 WOL / 智能插座才能再开机（重启能自己回来，就不吓唬用户）。
- **菜单里没有「电源体检」**：同一屏提供远程关机，却不提供关机 / 唤醒的前置条件检查。
  现在它排在两个关机项前面——没确认过前置条件就关机，很可能再也开不回来。
- **注册开机自启时密码明文回显**：菜单用 `input` 读 Windows 账户密码，屏幕后面有人就
  看得到。改用 `getpass`，与命令行 `bootstart` 路径保持一致。
- **自检报告里的 FAIL 容易被划过去**：满屏几十行输出，末尾现在再点名一次
  「需要先处理这 N 项：…」；检查顺序保持原样，不做重排。

### 工程与分发

- 分发 zip 里补上 `CHANGELOG.md`、`CONTRIBUTING.md` 与 `SECURITY.md`——README 里它们
  都是相对链接，漏发就是死链；相应地，README 相对链接的校验从「只查 `doc/`」放宽到
  「所有相对路径」。这一放宽当场抓出了 `SECURITY.md` 一直没进包。
- `install.ps1` 的 zip 兜底地址修正（原来指向 raw 根路径，必然 404）；
  `install.sh` 补上没装 git 时的分支归档兜底。
- 镜像 `:latest` 只由正式版更新，预发布 tag 不再顶掉它；
  Release 前置校验加上与 CI 同款的覆盖率门禁；CI 的 Python 作业加超时上限。
- `.dockerignore` 补上 `utils/local_sensitive.txt`；扩展清单版本号与后端版本对齐、
  去掉用不到的 `tabs` 权限；控制台两个「立即检测」入口共用一把锁，连点不会再并发跑两轮。
- **分支保护的必过检查从 2 项扩到 8 项**：六个测试矩阵格（`Linux`/`Windows` ×
  Python 3.10/3.12/3.13）纳入必过。矩阵格的检查名因此带上 OS——原来同一版本在
  两个平台同名，windows 那格的红会被 ubuntu 那格的绿顶掉，不改名就拦不住。
  提 PR 的人从「扩展逻辑 + 凭据扫描」两道门禁，变成还要过六个格的测试。

## [2.0.1] - 2026-10-14

tag 已推送，但发布流水线在打包校验处失败（见 [2.0.2]），未产出任何发布物。
条目并入 [2.0.2]。

## [2.0.0] - 2026-10-14

1.x 只解决「校园网断了自己重连」。2.0 把它做成「有电就联网、出门也能管」，
三件事都齐了：**无人值守**（系统级 service / plist 无需登录即启动、容器部署与
GHCR 多架构镜像、四平台单文件分发）、**远程开关机**（前置条件逐项体检并一键修、
唤醒计划按时间表发魔术包、macOS 无人登录也能关）、**多端接入**（PWA 加到主屏离线
可用、扫码配对免手抄令牌、Tailscale / RustDesk 向导）。

### 新增

- **扫码配对**（D2）：控制台生成 6 位一次性配对码（5 分钟过期、单次使用），
  手机打开 `#pair=码` 链接即换取正式会话，不用手抄令牌。
- **电源体检 `power prep`**（C1）：逐项检查远程开关机的前置条件——快速启动、
  魔术包唤醒、可唤醒设备、睡眠超时、远程桌面、自动登录、时间偏差、BIOS 来电自启
  （Linux/macOS 各有对应项）。能自动修的用 `--fix` 一键改，需提权的标「需人工」。
- **唤醒计划与设备清单**（C2）：按时间表（如 `mon-fri 07:30`）定时发唤醒包，
  每档每天最多一次；由监控进程顺带调度，不另起进程，单条失败只记事件不打断探活。
- **远程接入向导 `access --guide`**（C3）：装 Tailscale → 装 RustDesk →
  手机怎么点的三步指引，只检测不改网络配置；缺哪一步明确报出来并给各平台安装命令。
- **控制台「电源」页**（C4）：三层远程开机方案卡片（L1 来电自启+智能插座 /
  L2 常开跳板 WOL / L3 同网段 App）、体检结果表、唤醒计划与设备清单管理。
- **门户发现补 DNS 劫持判定**（C5）：域名被解析到 RFC 1918 私有段即判为门户劫持，
  内网 IP 作为门户线索加入候选。
- **控制台 PWA**（D1）：可安装到手机桌面；Service Worker 只缓存外壳，
  离线打开显示「服务不可达」而不是白屏，`/api/` 一律不缓存不兜底。
- **四平台单文件**（E1）：单文件产物从只有 Windows x64 扩到 Linux x64 / Linux arm64 /
  macOS arm64，后三个平台不必再自己装 Python。打 tag 前可用 `workflow_dispatch`
  先把四个平台各编一遍，不必等 Release 发出去才发现某个平台编不出来。
- **系统级服务文件**（E4）：`packaging/` 下新增 systemd 单元与 macOS LaunchDaemon，
  开机即连、不用等人登录——`bootstart install` 生成的一直是「登录后」语义，
  「有电就连」缺的正是这一层。
- **容器部署**（E2）：新增 `Dockerfile`、`docker-compose.yml` 与 `.dockerignore`。
  镜像以非 root 用户运行，`HEALTHCHECK` 打公开的 `/healthz`（用解释器自带的 urllib，
  不额外装 curl）；账号、事件与令牌都落在 `database/` 一个卷里。
  `.dockerignore` 把 `config.json` / `*.key` / `*.db` 挡在构建上下文外——
  `.gitignore` 挡得住提交，挡不住 `COPY`。
- **多架构镜像与 tailnet 组网**（E3）：打 tag 时构建 `linux/amd64` + `linux/arm64`
  推到 GHCR，普通 push 不构建镜像；另给 `docker-compose.tailscale.yml`，
  让控制台只在 tailnet 上可达，不必把 2268 映射到局域网。
- **首屏三大按钮 + 通知渠道预设**（D3+D4）：首屏加「关机 / 重启 / 立即检测」
  （拇指可达、带二次确认）；通知从「填一个 URL」升级为「选渠道 + 填 key」，
  内置 bark / Server酱 / 企业微信机器人 / 钉钉 / Telegram / ntfy 六种预设，
  并按掉线 / 恢复 / 电源 / 配对分级开关。

### 修复

- `notify`：refresh 改用 `getattr` 容错，最小假 Notifier 不再抛 `AttributeError`。
- **macOS 无人登录时关不掉机**：`power off` / `power reboot` 原先在 macOS 上一律走
  `osascript`，而它只在图形登录会话里可用——LaunchDaemon（无人登录）与 SSH 会话
  都拿不到 Apple Events，命令失败后表现为「点了关机，什么都没发生」，而那正是
  「无需登录」要解决的场景。现在无图形会话时回退到 `shutdown`；有图形会话时仍走
  `osascript`，保留「应用能正常退出」的优雅关机语义。

### 变更

- **深度优化 v2 阶段 A+B**：
  - A1 `openapi` 建父目录、README 归位；
  - A2 发布包补全，CI 加死链与凭据泄露闸门；
  - A3 README 补责任边界与三层远程开机降级表；
  - A4 修扩展请求被 403（同源豁免 + 显式令牌）；
  - A5 单实例锁改内核级文件锁，消除 TOCTOU 窗口；
  - B1 一键安装 `install.ps1` / `install.sh`；
  - B2 计划任务加固 + 中文权限判定；
  - B4 `bootstart verify` 自证「开机后确实跑过」；
  - B5 登录失败分类熔断（终端凭据 600 秒冷却）。

### 文档

- 新增《深度优化方案 v2》《资料汇编：设计思路与源码参考》；
  `doc/工作状态存档.md` 补阶段 C；新增 `CONTRIBUTING.md` 与规则投稿 issue 模板。

### 内部

- 覆盖率治理：补齐锁、日志、自启动、菜单、快捷键、加密、电源、权限、接入等模块的
  降级分支与跨平台分支用例，整体覆盖率 90% → 92%；随后给 `server.py` 补 37 条
  边界与失败分支用例（87% → 100%），CI 挂上 `--cov-fail-under=90` 门禁。
- 扩展侧补 `loginByFetch` / `encodePassword` / `classify` 的模块级注释，
  测试按「纯函数 / 探活与登录 / 状态与消息」分三组汇总。
- 提交前钩子、Dependabot、CodeQL。
- README 命令冒烟测试，防止文档与代码漂移。
- HTTPS 上下文收敛到 `tls.portal_context`：探活 / 门户 / 深澜 / 门户发现四处原先
  各建一份，`check_hostname` 与 `verify_mode` 的先后顺序只在一处把关。
- `cli.py` 按主题拆成 `cli/` 包（account / net / power / service / system），
  解析器与入口留在包内 `__init__`，各子命令的 `--help` 输出逐行不变；
  菜单与快捷方式共用的提权命令行构造收进 `shortcuts.elevate_command_line`。
- `packaging/` 下的服务文件加防漂移测试：启动参数必须逐字等于
  `bootstart.launch_args()`、注册目标必须是「机器起来」而非「用户登录」、
  编码变量在、换行为 LF（新增 `.gitattributes` 把 unit 文件钉死成 LF，
  免得 Windows 上 `core.autocrlf` 把 CR 带进 systemd 的值里）。
- 发布流程的冒烟从「跑一下 `--version`」加强成断言真的读到规则：
  冻结后最容易静默出错的不是代码而是数据，`profiles` 目录没打进去时
  程序会一声不响地变成「0 条规则」。
- compose 文件显式写了 `name:`：不写就取目录名当项目名，而本仓库目录名
  「校园网自连」消毒之后是空串，`docker compose up` 会直接报
  `project name must not be empty`。

## [1.6.0] - 2026-10-12

### 新增

- 单文件 EXE（Windows 免装 Python），并接进发布流程。

### 测试

- 冻结路径用例改成跨平台不变量，去掉对具体平台路径的断言。

## [1.5.0] - 2026-10-12

### 新增

- 控制台 API 契约（OpenAPI）与 `/api/v1` 别名。

### 文档

- README 补截图。

## [1.4.0] - 2026-10-12

### 变更

- 扩展优先把检测交给本地服务，减少扩展与 Python 两套实现的漂移；
  本地服务不可用时静默回落到扩展自己的登录。

## [1.3.0] - 2026-10-12

### 新增

- 桌面入口扩成覆盖全部功能的菜单，并补手机窄屏适配。

## [1.2.0] - 2026-10-12

### 新增

- 字段候选接入登录路径，补 fixture 回归集与版本更新提示。

## [1.1.0] - 2026-10-12

### 新增

- 规则层接入认证判定，并打通 fixture 投稿闭环。

## [1.0.0] - 2026-10-12

首个公开版本：电脑有电就自动连上校园网，掉线自动重连，并能远程决定开关机。

### 新增

- 登录、掉线自动重连、开机自启动的基础闭环；补齐无人值守能力。
- 浏览器扩展：GBK 门户解码 + 稳定性加固。
- 深澜 SRUN 认证，以及前端 toast 去重。
- 登录过程实时进度反馈 + 本地模拟门户，便于离线验收。
- 局域网控制台令牌认证、Wi-Fi 身份检查与凭据封装升级。
- 远程电源、桌面快捷方式与多端访问；远程开机信息与语义澄清。
- 一键配置，降低上手门槛。
- 端口预检：端口被占用时说人话，而不是让命令挂着。
- 门户适配规则层：新增一所学校只需加一条数据。

### 修复

- SRUN 加密与门户复核按真实 `Portal.js` 对齐；换表 Base64 之前误用标准表（等于没换）。
- `result:10` / `result:12` 被误判成登录成功。
- 302 不等于掉线——正常跳转曾被误判。
- 四处 HTTP 请求强制直连，不再读 `http_proxy`。
- `_pid_alive` 在超大 PID 上抛 `OverflowError`。
- 浏览器登录的两个致命缺陷；适配西北农林科大 `srun_portal_pc` 门户。
- 手动检测不再被残留的停止标志打断。
- 裁剪统计改存 `settings`，不再自喂事件表。
- 打包时排除本地日志文件。
- 修复计划任务注册的真实缺陷；`status` 如实说明当前启动项的语义。
- 收紧入口安全与并发边界；限制探活跳转并加强发布安全检查；
  完善校园网门户相对跳转发现；修复发布凭据扫描脚本。

### 测试

- 补 CLI 与浏览器登录测试，覆盖率 75% → 88%。
- 补平台相关分支测试，`crypto` 75% → 98%。
- 补 `/api/progress` 实时进度路由、西北农林科大回归、HTTP 测试服务生命周期、
  探活线程正常退出等用例。

### 变更

- 公开前脱敏，并把桌面快捷方式合并为一个入口。
- 测试里的真实学号换成假学号；`config.json` 规则锚定到仓库根。
- 分离开发依赖并统一发布扫描。

### 文档

- 开源发布准备（README / LICENSE / CI / Release）、自测指南、
  端口冲突应对说明，以及「提交目标为 `origin/main`」的入库约定。

[2.23.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.22.0...v2.23.0
[2.22.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.21.0...v2.22.0
[2.21.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.20.0...v2.21.0
[2.20.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.19.0...v2.20.0
[2.19.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.18.0...v2.19.0
[2.18.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.17.0...v2.18.0
[2.17.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.16.0...v2.17.0
[2.16.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.15.0...v2.16.0
[2.15.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.14.0...v2.15.0
[2.14.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.13.0...v2.14.0
[2.13.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.12.1...v2.13.0
[2.12.1]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.12.0...v2.12.1
[2.12.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.11.0...v2.12.0
[2.11.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.10.0...v2.11.0
[2.10.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.9.0...v2.10.0
[2.9.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.8.0...v2.9.0
[2.8.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.7.0...v2.8.0
[2.7.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.6.0...v2.7.0
[2.6.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.5.0...v2.6.0
[2.5.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.4.0...v2.5.0
[2.4.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.2.1...v2.3.0
[2.2.1]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.1.2...v2.2.0
[2.1.2]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.1.1...v2.1.2
[2.1.1]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.0.2...v2.1.0
[2.0.2]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/enmingxiong821-cloud/campusnet/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v1.6.0...v2.0.0
[1.6.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/enmingxiong821-cloud/campusnet/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/enmingxiong821-cloud/campusnet/releases/tag/v1.0.0
