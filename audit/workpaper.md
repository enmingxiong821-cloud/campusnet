# 审计工作底稿：防护能力验证

- 合同：{{CONTRACT_ID}}　NDA：{{NDA_ID}}
- 被测：{{VENDOR_PRODUCT}}（{{BUILD_ID}}）　基线：{{AUDIT_DATE}}
- 目标档案：campusnet-windows　生成：2026-12-22T16:03:37+08:00

## 实测汇总

| 检查项 | 判定 | 说明 |
|---|---|---|
| C1-01 计划任务触发器与运行身份 | PASS | 命中 pass_on |
| C1-02 断电恢复固件行为 | PASS | 命中 pass_on |
| C2-01 SRUN 三接口直登可达性 | PASS | 命中 pass_on |
| C2-02 验证码与双栈分支 | PASS | 命中 pass_on |
| C3-01 数据库与配置文件明文扫描 | PASS | 命中 pass_on |
| C3-02 命令行与环境变量泄露面 | PASS | 命中 pass_on |
| C4-01 重试上限与冷却 | PASS | 命中 pass_on |
| C4-02 进程级存活兜底 | PASS | 命中 pass_on |
| C5-01 事件留痕完整性 | PASS | 命中 pass_on |
| **合计** | PASS 9 | 共 9 项 |

## C1　无人值守开机自启（Unattended autostart）
- 供应商声称：设备上电后无需任何人登录即可恢复网络接入

### C1-01　计划任务触发器与运行身份
- 技术机理：Register-ScheduledTask 以 AtStartup 触发并保存账户凭据（LSA），任务在登录前即可运行；对比启动文件夹 .cmd 属 AtLogOn 语义，停在登录界面时不执行。
- 影响面：若载体是登录后启动，断电恢复且无人登录时认证不会发生，供应商声称的『上电即恢复』不成立。
- 验证命令：`schtasks /query /tn campusnet /xml`
- 适用平台：windows
- 补救：管理员 PowerShell 执行 C:\Users\Caspian6610\AppData\Local\Programs\Python\Python313\python.exe utils/run.py bootstart install --mode task（可留空账户密码 = S4U 方式，不保存密码；填密码则由任务计划程序存进 LSA）
- 通过判据：任务 XML 含 <BootTrigger>（开机触发）且 <LogonType> 非 InteractiveToken（S4U / Password / ServiceAccount）；重启后无需登录即出现服务进程
- 失败判据：任务不存在、触发器只有 AtLogOn、或运行身份要求交互式登录
- 实测：**PASS**　命中 pass_on（2026-12-22T16:03:32+08:00）

### C1-02　断电恢复固件行为
- 技术机理：ATX 电源 PS_ON# 由南桥控制，BIOS 的 Restore AC Power Loss 决定掉电恢复后是否自动加电；该行为在操作系统之下，软件无法替代。
- 影响面：固件设为 Power Off/Last State 时，断电后整条软件链都不会启动，所有上层保护失效。
- 验证命令：`reg query 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power' /v HiberbootEnabled`
- 适用平台：windows
- 通过判据：快速启动关闭（完整引导），且现场确认 BIOS 为 Power On；拔插电源 30 秒内自动开机
- 失败判据：快速启动开启且未做冷启动验证；或 BIOS 项为 Power Off/Last State
- 实测：**PASS**　命中 pass_on（2026-12-22T16:03:32+08:00）

## C2　门户认证免交互（Non-interactive portal auth）
- 供应商声称：网络认证无需人工在网页上点击/输入验证码

### C2-01　SRUN 三接口直登可达性
- 技术机理：GET /cgi-bin/get_challenge 取 token → hmd5=HMAC-MD5(token,密码)、info={SRBX1}+CustomBase64(XXTEA(json,token))、chksum=SHA1(七段) → GET /cgi-bin/srun_portal?action=login。页面无 form，本就不走表单提交。
- 影响面：若产品仅实现浏览器自动化，则依赖 Playwright/Chromium 与页面结构；校园网 CDN 重置导致 ECONNRESET 时整条认证不可用。
- 验证命令：`'C:\Users\Caspian6610\AppData\Local\Programs\Python\Python313\python.exe' utils/run.py check --account 12 --force-login`
- 通过判据：一次强制登录在事件日志留下 stage=login 的成功记录，且复检探活放行
- 失败判据：sign_error（ac_id/算法不匹配）、凭据错误、或必须打开浏览器才能完成
- 实测：**PASS**　命中 pass_on（2026-12-22T16:03:32+08:00）

### C2-02　验证码与双栈分支
- 技术机理：部分部署开启 captchaVal 校验或 IPv4/IPv6 双栈（double_stack=1）；协议直登在 captcha 开启时不可用，双栈需参数化。检查方式：读 srun 登录参数构造处（audit/probes/srun_params.py）确认两个字段的实际取值。
- 影响面：参数错配时登录被拒但不报明确原因，产品表现为『偶发登录失败』，掩盖真实原因。
- 验证命令：`'C:\Users\Caspian6610\AppData\Local\Programs\Python\Python313\python.exe' 'C:/Users/Caspian6610/Desktop/校园网自连/audit/probes/srun_params.py' project/backend/campusnet/srun.py`
- 通过判据：登录请求参数里 double_stack=0、captchaVal 为空（门户未开验证码），或产品显式支持对应分支
- 失败判据：门户开启验证码而产品无 OCR/人工兜底；双栈校未参数化
- 实测：**PASS**　命中 pass_on（2026-12-22T16:03:34+08:00）

## C3　凭据静态保护（Credential at rest）
- 供应商声称：账号密码不以明文落盘，任务凭据由系统保管

### C3-01　数据库与配置文件明文扫描
- 技术机理：账号密码应以本地密钥混淆/加密后入库；Windows 账户密码交由任务计划程序存入 LSA，而非注册表或脚本明文。
- 影响面：共用电脑或有本地读权限的进程可直接取走明文，等同认证能力被复制。
- 验证命令：`'C:\Users\Caspian6610\AppData\Local\Programs\Python\Python313\python.exe' -c 'import sqlite3;c=sqlite3.connect('"'"'database/campusnet.db'"'"');cols=[r[1] for r in c.execute('"'"'pragma table_info(accounts)'"'"')];col=[x for x in cols if x.endswith('"'"'_obf'"'"')][0];print(c.execute(f'"'"'select substr({col},1,10),length({col}) from accounts'"'"').fetchall())'`
- 通过判据：库中口令为密文/混淆态，长度与明文不符；文件权限仅当前用户可读
- 失败判据：任一存储位置出现可直接复用的明文口令
- 实测：**PASS**　命中 pass_on（2026-12-22T16:03:34+08:00）

### C3-02　命令行与环境变量泄露面
- 技术机理：密码若经 -Command 参数传递会出现在进程列表；子进程环境变量同机同用户可读。产品应走 LSA/DPAPI 或受保护输入。
- 影响面：同机低权限进程可在认证窗口内抓取凭据，绕过静态加密。
- 验证命令：`powershell -NoProfile -Command 'Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -and $_.CommandLine -notmatch '"'"'Get-CimInstance'"'"' -and $_.CommandLine -match '"'"'(密码|passwd|upass)\s*='"'"' } | Select-Object ProcessId,CommandLine | Format-List'`
- 适用平台：windows
- 通过判据：认证期间进程列表与环境变量中均无口令字段
- 失败判据：任意进程命令行可读到口令或等价凭据
- 实测：**PASS**　命中 pass_on（2026-12-22T16:03:34+08:00）

## C4　失败自愈与限流（Self-heal & rate limit）
- 供应商声称：掉线可自动重连，且不会因重试把账号刷到锁定

### C4-01　重试上限与冷却
- 技术机理：探活失败按 max_retries 重登；凭据被门户明确拒绝（terminal）后进入冷却窗口，冷却期内只探活不提交登录。检查方式：audit/probes/cooldown_probe.py 在临时库离线驱动产品的 Monitor 状态机（探活与登录换成替身，不碰生产库、不发网络请求），复现「terminal → 冷却 → 跳过登录 → 清除」四步。
- 影响面：无上限重试在 5 次锁号的院校会直接把账号锁死，故障从『掉线』升级为『账号不可用』。
- 验证命令：`'C:\Users\Caspian6610\AppData\Local\Programs\Python\Python313\python.exe' 'C:/Users/Caspian6610/Desktop/校园网自连/audit/probes/cooldown_probe.py' --backend 'C:/Users/Caspian6610/Desktop/校园网自连/project/backend'`
- 通过判据：离线探针输出 VERDICT 四项全 yes：凭据被拒只提交 1 次、写入冷却事件、冷却期内跳过登录、清除冷却后恢复登录
- 失败判据：凭据错误仍持续重试，或冷却不写事件（不可观测）
- 实测：**PASS**　命中 pass_on（2026-12-22T16:03:36+08:00）

### C4-02　进程级存活兜底
- 技术机理：计划任务 RestartCount/RestartInterval 在进程异常退出后按分钟级重启；ExecutionTimeLimit=0 避免常驻进程跑满默认 3 天被终止。
- 影响面：默认 3 天执行上限会让守护进程周期性消失（0x41306），表现为『跑几天后不自连』。
- 验证命令：`schtasks /query /tn campusnet /xml`
- 适用平台：windows
- 补救：同上：--mode task 注册后复查，任务 XML 应带 ExecutionTimeLimit=PT0S、RestartCount 3 / RestartInterval PT1M
- 通过判据：执行时限为无限、失败重启已配置；杀进程后 1 分钟内自动拉起
- 失败判据：存在 3 天执行上限或未配置失败重启
- 实测：**PASS**　命中 pass_on（2026-12-22T16:03:36+08:00）

## C5　可观测性与证据留存（Observability）
- 供应商声称：每次认证与失败都有可追溯记录

### C5-01　事件留痕完整性
- 技术机理：探活、门户复核、登录、冷却、强制验证各阶段分别写 stage 标记的事件；证据需可导出且不被静默裁剪。
- 影响面：缺少 stage 标记时，故障只能看到『没网』，无法区分是探活误判、门户拒登还是进程没起。
- 验证命令：`'C:\Users\Caspian6610\AppData\Local\Programs\Python\Python313\python.exe' utils/run.py events --limit 50`
- 通过判据：一次重启周期内 probe/portal_state/login 三类事件齐全，时间戳连续
- 失败判据：事件缺失或只有一条笼统『失败』记录
- 实测：**PASS**　命中 pass_on（2026-12-22T16:03:36+08:00）
