"""一键自检：把「无人值守到底处在什么状态」集中成一次输出。

doctor 只做只读检查（默认再加一次真实探活），不会登录、不会改配置、不会写事件。
数据库部分先用只读连接核对结构版本（审查 P3-89）：旧结构只提示「下次启动会执行
迁移」，不会在自检时就地迁移；结构已是当前版本时才打开存储读取账号与通知配置。
用途很具体：机器在宿舍、人在外面，需要一条命令回答「它到底能不能连上、
为什么连不上、日志在哪」。
"""

from __future__ import annotations

import json
import os
import platform
import re
import sqlite3
import stat as stat_mod
import sys
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from . import __version__, bootstart, ports
from . import crypto as crypto_mod
from . import probe as probe_mod
from .lockfile import SingleInstance, pid_alive
from .paths import (
    API_HOST,
    API_PORT,
    ROOT,
    api_token_path,
    db_path,
    instance_lock_path,
)

OK = "ok"
WARN = "warn"
FAIL = "fail"

# 审查 review10 security-core-1：留作「urllib.request.urlopen 是否被测试打桩」的
# 基线——test_doctor 通过替换 urllib.request.urlopen 注入假响应，真实调用则一律走
# updater._build_api_opener()（只认 http(s) 重定向、保留环境代理）。
_STOCK_URLOPEN = urllib.request.urlopen

_LABEL = {OK: "OK  ", WARN: "WARN", FAIL: "FAIL"}
PROBE_TIMEOUT = 4.0


@dataclass
class Check:
    name: str
    status: str
    detail: str


def _environment_check() -> Check:
    version = ".".join(str(item) for item in sys.version_info[:3])
    if sys.version_info < (3, 10):
        return Check("运行环境", FAIL, f"Python {version} 低于要求的 3.10")
    system = f"{platform.system()} {platform.release()}"
    return Check("运行环境", OK, f"Python {version}（{system}），程序 {__version__}")


def _root_check() -> Check:
    """数据目录要可写：数据库、日志都落在它下面（冻结运行时是用户目录）。"""
    label = "数据目录" if getattr(sys, "frozen", False) else "仓库目录"
    marker = ROOT / ".campusnet-doctor.tmp"
    try:
        # 审查 ops-platform-5：冻结版全新安装时数据目录还不存在（要等后面的
        # _storage_check 才创建），先建目录再写探针，否则首次 setup 会把
        # 「目录不存在」误报成「不可写」并退出 1。
        ROOT.mkdir(parents=True, exist_ok=True)
        marker.write_text("ok", encoding="utf-8")
    except OSError as exc:
        return Check(label, FAIL, f"{ROOT} 不可写：{exc}")
    finally:
        try:
            marker.unlink()
        except OSError:
            pass
    return Check(label, OK, str(ROOT))


def _read_schema_version(path: Path) -> int | None:
    """只读连接读 PRAGMA user_version；文件不存在/打不开返回 None。

    审查 P3-89：Store() 构造就会 init_db（建表/迁移/写 user_version），
    直接用它会把手检变成就地迁移，也让「结构版本旧」的提示成死代码。
    审查 review9 storage-config-1：与 storage._read_user_version 共用同一只读打开
    口径（无 -wal 的 WAL 库用 immutable=1，有 -wal 复制到临时目录），只读介质上
    也能读出版本，且不在数据目录留下 -shm/-wal。
    """
    from .storage import _read_user_version

    return _read_user_version(path)


def _is_readonly_db_error(exc: BaseException) -> bool:
    """Store 建写连接失败是否因为数据库/目录只读（审查 review9 storage-config-1）。"""
    text = str(exc).lower()
    return (
        "readonly" in text
        or "read-only" in text
        or "unable to open database file" in text
        or "permission denied" in text
    )


def _storage_check() -> tuple[Check, Any | None]:
    from .storage import SCHEMA_VERSION, Store, integrity_check

    path = db_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return Check("数据库", FAIL, f"无法创建目录 {path.parent}：{exc}"), None
    # 审查 storage-config-11：先只读跑 PRAGMA quick_check。库文件损坏（断电、WAL
    # 未落、磁盘故障）时给出可读结论，并提示保留 -wal/-shm，不再只靠 Store() 抛
    # 裸的 DatabaseError；文件不存在时视为通过（首次启动才创建）。
    healthy, detail = integrity_check(path)
    if not healthy:
        return (
            Check(
                "数据库",
                FAIL,
                f"{path} 完整性检查失败：{detail}；"
                "若同目录下有 -wal / -shm 文件请一并保留，可用 db-restore 从备份恢复",
            ),
            None,
        )
    # 审查 P3-89：先只读看结构版本。旧库只提示待迁移、不在这里迁移；
    # 否则 doctor / setup 的「检查」会顺手改库，提示分支也永远走不到。
    before = _read_schema_version(path)
    if before is not None and before < SCHEMA_VERSION:
        detail = f"{path}（结构版本 {before}/{SCHEMA_VERSION}）"
        return Check("数据库", WARN, f"{detail}，下次启动会执行迁移（自检不改库）"), None
    try:
        store = Store(path)
    except sqlite3.OperationalError as exc:
        # 审查 review9 storage-config-1：只读介质 / 只读目录上的完好 WAL 库已通过
        # integrity_check 与版本读取，但 Store() 需要可写连接（WAL 要建 -shm）。
        # 不再报「无法打开」FAIL 误导排障，降为 WARN 说明读不了账号/通知配置。
        if _is_readonly_db_error(exc):
            return (
                Check(
                    "数据库",
                    WARN,
                    f"{path}（结构版本 {before}/{SCHEMA_VERSION}）："
                    "数据库只读或所在目录不可写，无法建立写连接读取账号与通知配置",
                ),
                None,
            )
        return Check("数据库", FAIL, f"无法打开 {path}：{type(exc).__name__}: {exc}"), None
    except Exception as exc:  # noqa: BLE001 - 打不开就如实报，不带崩整个自检
        return Check("数据库", FAIL, f"无法打开 {path}：{type(exc).__name__}: {exc}"), None
    conn = store.connect()
    try:
        version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    finally:
        conn.close()
    detail = f"{path}（结构版本 {version}/{SCHEMA_VERSION}）"
    return Check("数据库", OK, detail), store


def _accounts_check(store: Any) -> Check:
    accounts = store.list_accounts()
    enabled = [item for item in accounts if item.enabled]
    if not accounts:
        return Check("账号", WARN, "还没有账号：先跑 discover 再 add，或在 Web 控制台添加")
    return Check("账号", OK, f"共 {len(accounts)} 个，启用 {len(enabled)} 个")


def _lock_check() -> Check:
    path = instance_lock_path()
    lock = SingleInstance(path)
    holder = lock.holder_pid()
    if lock.is_held_by_other_process():
        return Check("实例锁", WARN, f"已有服务实例在运行（持有者 PID {holder}，{path}）")
    if path.exists():
        # 判定以内核文件锁为准，所以残留文件不影响启动；这里只把原因说清楚。
        if holder and pid_alive(holder):
            return Check(
                "实例锁",
                OK,
                f"锁文件残留，记录的 PID {holder} 仍在运行但没有持有文件锁"
                f"（多半是无关进程，PID 被系统复用了）；不影响启动（{path}）",
            )
        return Check("实例锁", OK, f"锁文件是上次异常退出的残留（{path}），不影响启动")
    return Check("实例锁", OK, f"未被占用（{path}）")


def _token_check() -> Check:
    path = api_token_path()
    if not path.exists():
        return Check("控制台令牌", OK, f"尚未生成（{path}），首次以非回环地址启动时创建")
    if os.name != "posix":
        return Check("控制台令牌", OK, f"已存在（{path}），Windows 权限由 ACL 管理")
    mode = stat_mod.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        return Check("控制台令牌", WARN, f"权限过宽 {oct(mode)}（建议 0o600）：{path}")
    return Check("控制台令牌", OK, f"权限 {oct(mode)}：{path}")


def _keyfile_check() -> Check:
    """本机加密密钥文件权限（security-core-7）：POSIX 上读取时会收紧到 0600，这里只报状态。"""
    if os.environ.get("CAMPUSNET_OBF_KEY"):
        return Check("加密密钥", OK, "来自环境变量 CAMPUSNET_OBF_KEY，无本机密钥文件")
    # 审查 storage-config-10：与 crypto 共用同一份路径解析（strip + expanduser + 空回退
    # 默认），空白环境变量下不再检查名为空格的文件、漏报真实默认密钥的权限。
    path = crypto_mod.key_file_path()
    if not path.exists():
        return Check("加密密钥", OK, f"尚未生成（{path}），首次加密写入时创建（0600）")
    if os.name != "posix":
        return Check("加密密钥", OK, f"已存在（{path}），Windows 权限由 ACL 管理")
    mode = stat_mod.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        return Check(
            "加密密钥", WARN, f"权限过宽 {oct(mode)}（应为 0o600，下次读取会自动收紧）：{path}"
        )
    return Check("加密密钥", OK, f"权限 {oct(mode)}：{path}")


def _bootstart_check() -> Check:
    try:
        result = bootstart.status()
    except Exception as exc:  # noqa: BLE001 - 查询失败不该中断自检
        return Check("开机自启动", WARN, f"查询失败：{type(exc).__name__}: {exc}")
    where = f"（{result.path}）" if result.path else ""
    if result.installed and not getattr(result, "effective", True):
        return Check("开机自启动", FAIL, f"已注册但不会生效：{result.detail}{where}")
    status = OK if result.installed else WARN
    return Check("开机自启动", status, f"{result.detail}{where}")


def _port_check(host: str, port: int) -> Check:
    if ports.is_port_free(port, host=host):
        return Check("服务端口", OK, f"{host}:{port} 空闲")
    conflict = ports.describe_conflict({port: "服务"}, host=host)
    return Check("服务端口", WARN, conflict or f"{host}:{port} 已被占用")


def _log_check() -> Check:
    from .logging_setup import log_path

    target = log_path()
    if target.exists():
        return Check("运行日志", OK, str(target))
    return Check("运行日志", OK, f"本次运行会写入 {target}")


def _probe_checks(store: Any) -> list[Check]:
    checks: list[Check] = []
    for account in store.list_accounts(enabled_only=True):
        result = probe_mod.probe_configured(account.probe_url, timeout=PROBE_TIMEOUT)
        detail = f"{result.status} - {result.detail[:80]}"
        checks.append(Check(f"探活 {account.name}", OK if result.online else WARN, detail))
    if not checks:
        checks.append(Check("探活", WARN, "没有启用的账号，跳过"))
    return checks


UPDATE_API = (
    "https://api.github.com/repos/enmingxiong821-cloud/campusnet/releases/latest"
)


def compare_versions(local: str, latest: str) -> str:
    """返回 "same" / "newer" / "older"，只比数字段，避免预发布后缀误判。"""

    def parts(text: str) -> tuple[int, ...]:
        items: list[int] = []
        for chunk in str(text).lstrip("v").split("."):
            # 审查 cli-api-8：只认 ASCII 十进制数字——str.isdigit() 对上标数字
            # （"²"）也返回 True，int("²") 直接 ValueError；超长数字串还会撞上
            # int() 的 4300 位上限。截到 18 位足够比较，也不会抛。
            digits = "".join(ch for ch in chunk if ch.isascii() and ch.isdigit())
            items.append(int(digits[:18]) if digits else 0)
        return tuple(items)

    left, right = parts(local), parts(latest)
    # 补齐位数再比较：1.1 与 1.1.0 是同一个版本，不该被判成「旧」。
    width = max(len(left), len(right))
    left = left + (0,) * (width - len(left))
    right = right + (0,) * (width - len(right))
    if left == right:
        return "same"
    return "older" if left < right else "newer"


def _update_check(enabled: bool = True) -> Check:
    """对比本地版本与 GitHub 最新 Release。

    联网失败一律当成「没检查」：检查更新只是锦上添花，
    绝不能因为它把 doctor 搞成红叉。
    """
    if not enabled:
        return Check("版本", OK, f"当前 {__version__}（未联网检查更新）")
    import json

    try:
        request = urllib.request.Request(
            UPDATE_API,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "campusnet",
            },
        )
        urlopen = urllib.request.urlopen
        if urlopen is not _STOCK_URLOPEN:
            # 既有用例（test_doctor）通过替换 urllib.request.urlopen 打桩
            response_cm = urlopen(request, timeout=4)
        else:
            # 审查 review10 security-core-1：走只认 http(s) 重定向的 opener
            # （updater._build_api_opener：默认 ProxyHandler() 保留环境代理 +
            # probe._HttpOnlyRedirect，不装 FTP/File handler）；默认 urlopen 会跟随
            # 302 到 ftp://host:port 并对该端口发起 FTP 连接（SSRF/端口探测原语）。
            from . import updater as updater_mod

            response_cm = updater_mod._build_api_opener().open(request, timeout=4)
        with response_cm as response:
            payload = json.loads(response.read().decode("utf-8", "replace"))
        latest = str(payload.get("tag_name", "")).strip()
    except Exception:  # noqa: BLE001 - 检查更新失败不影响自检结论
        return Check("版本", OK, f"当前 {__version__}（没能获取最新版本，已忽略）")
    if not latest:
        return Check("版本", OK, f"当前 {__version__}（没能获取最新版本，已忽略）")
    relation = compare_versions(__version__, latest)
    if relation == "older":
        return Check(
            "版本",
            WARN,
            f"有新版本 {latest}（当前 {__version__}，可到 Releases 下载）",
        )
    if relation == "same":
        return Check("版本", OK, f"当前 {__version__}（已是最新）")
    return Check("版本", OK, f"当前 {__version__}（比最新发布还新）")


def _tun_check(platform_name: str | None = None) -> Check:
    """检测默认路由里有没有 Clash/Mihomo 等 TUN 虚拟网卡的 fake-ip 网关。

    198.18.0.0/15 是 RFC 2544 测试段，常见 TUN 代理拿它当 fake-ip 网关。它一旦
    成为默认路由，门户、探活与登录流量都可能被接管，表现为「明明连着校园网却
    登不上 / 报连接超时」。这里只提示，不自动改路由。"""
    from . import netmatch as netmatch_mod

    name = platform_name or ("nt" if os.name == "nt" else "posix")
    gateways: list[str] = []
    if name == "nt":
        routes = netmatch_mod._parse_windows_default_routes(
            netmatch_mod._run(["route", "print", "-4"])
        )
        gateways = [gateway for gateway, _iface, _metric in routes]
    else:
        text = netmatch_mod._run(["ip", "route", "show", "default"])
        gateways = re.findall(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)", text or "")
        if not gateways:
            text = netmatch_mod._run(["route", "-n", "get", "default"])
            gateways = re.findall(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", text or "")
    fake = [gateway for gateway in gateways if netmatch_mod._is_fake_gateway(gateway)]
    if fake:
        return Check(
            "代理/TUN 干扰",
            WARN,
            f"默认路由里有 TUN 虚拟网关 {', '.join(fake[:2])}（198.18.0.0/15）："
            "Clash/Mihomo 等 TUN 可能接管门户与探活流量；"
            "请把校园网网段和门户 IP 设为 DIRECT 或关闭 TUN",
        )
    if gateways:
        return Check("代理/TUN 干扰", OK, f"默认路由正常（网关 {', '.join(gateways[:2])}）")
    return Check("代理/TUN 干扰", OK, "未检测到 TUN 虚拟默认路由")


# NCSI 主动探测的微软默认值（Win10 1607+/Win11）：注册表 NlaSvc\Parameters\Internet。
_NCSI_INTERNET_KEY = r"SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet"
_NCSI_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator"
_NCSI_DEFAULT_HOSTS = (
    "www.msftconnecttest.com", "ipv6.msftconnecttest.com", "www.msftncsi.com", "dns.msftncsi.com",
)
# doctor 关注的关键网络服务：名称 → (说明, 被禁用后的恢复命令 start= 值)
_NET_SERVICES = (
    ("WlanSvc", "WLAN AutoConfig（无线连接）", "demand"),
    ("RmSvc", "Radio Management（Wi-Fi/飞行模式开关）", "demand"),
    ("NlaSvc", "Network Location Awareness（网络位置感知）", "demand"),
    ("Dhcp", "DHCP Client", "auto"),
    ("Dnscache", "DNS Client", "auto"),
)


def _winreg_values(path: str, names: tuple[str, ...]) -> dict[str, Any]:
    """读 HKLM 某键下的若干值；非 Windows / 键不存在 / 读不到都返回 {}（测试可打桩）。"""
    try:
        import winreg
    except ImportError:
        return {}
    out: dict[str, Any] = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            for name in names:
                try:
                    value, _typ = winreg.QueryValueEx(key, name)
                except OSError:
                    continue
                out[name] = value
    except OSError:
        return {}
    return out


def _read_ncsi_settings() -> dict[str, Any]:
    """NCSI 主动探测配置：Internet 键的四个值 + 策略键的 EnableActiveProbing（若设）。"""
    settings = _winreg_values(
        _NCSI_INTERNET_KEY,
        ("EnableActiveProbing", "ActiveWebProbeHost", "ActiveWebProbePath", "ActiveWebProbeContent"),
    )
    policy = _winreg_values(_NCSI_POLICY_KEY, ("EnableActiveProbing",))
    if "EnableActiveProbing" in policy:
        settings["PolicyEnableActiveProbing"] = policy["EnableActiveProbing"]
    return settings


def _read_network_service_starts() -> dict[str, int]:
    """关键网络服务的注册表 Start 值（2=自动 3=手动 4=禁用）；读不到的略过。"""
    starts: dict[str, int] = {}
    for name, _desc, _fix in _NET_SERVICES:
        values = _winreg_values(rf"SYSTEM\CurrentControlSet\Services\{name}", ("Start",))
        start = values.get("Start")
        if isinstance(start, int):
            starts[name] = start
    return starts


def _ncsi_check(platform_name: str | None = None) -> Check:
    """检查 Windows NCSI 主动探测配置：被关闭或被改坏时任务栏会误报「无 Internet」。"""
    name = platform_name or ("nt" if os.name == "nt" else "posix")
    if name != "nt":
        return Check("系统联网探测 (NCSI)", OK, "非 Windows 平台，跳过 NCSI 配置检查")
    settings = _read_ncsi_settings()
    if not settings:
        return Check("系统联网探测 (NCSI)", OK, "读不到 NCSI 注册表配置（按系统默认处理）")
    disabled = any(
        settings.get(key) in (0, "0") for key in ("EnableActiveProbing", "PolicyEnableActiveProbing")
    )
    if disabled:
        return Check(
            "系统联网探测 (NCSI)",
            WARN,
            "NCSI 主动探测已关闭（EnableActiveProbing=0）：Windows 任务栏可能把已联网显示成「无 Internet」"
            f"或延迟识别网络；恢复：把 HKLM\\{_NCSI_POLICY_KEY} 的 EnableActiveProbing 改成 1 或删掉，"
            f"HKLM\\{_NCSI_INTERNET_KEY} 的 EnableActiveProbing 设回 1",
        )
    host = str(settings.get("ActiveWebProbeHost") or "").strip()
    if host and host.lower() not in _NCSI_DEFAULT_HOSTS:
        return Check(
            "系统联网探测 (NCSI)",
            WARN,
            f"NCSI 探测域名被改成了 {host}（默认 www.msftconnecttest.com）：可能是被加速器/校园工具改过，"
            "系统联网状态判断可能失真；把 NlaSvc\\Parameters\\Internet\\ActiveWebProbeHost 改回 www.msftconnecttest.com",
        )
    shown = host or "www.msftconnecttest.com"
    path = str(settings.get("ActiveWebProbePath") or "connecttest.txt")
    return Check("系统联网探测 (NCSI)", OK, f"主动探测开启（{shown}/{path}）")


def _net_services_check(platform_name: str | None = None) -> Check:
    """关键网络服务是否被禁用（Start=4）：WlanSvc / RmSvc / NlaSvc / Dhcp / Dnscache。"""
    name = platform_name or ("nt" if os.name == "nt" else "posix")
    if name != "nt":
        return Check("关键网络服务", OK, "非 Windows 平台，跳过网络服务启动类型检查")
    starts = _read_network_service_starts()
    if not starts:
        return Check("关键网络服务", OK, "读不到网络服务启动类型（按系统默认处理）")
    disabled = [item for item in _NET_SERVICES if starts.get(item[0]) == 4]
    if disabled:
        fixes = "；".join(f"sc config {svc} start= {fix}" for svc, _d, fix in disabled)
        names = "、".join(f"{svc}（{desc}）" for svc, desc, _f in disabled)
        return Check("关键网络服务", WARN, f"被禁用：{names}——无线/联网可能起不来；恢复：{fixes}")
    return Check("关键网络服务", OK, "WlanSvc / RmSvc / NlaSvc / Dhcp / Dnscache 均未禁用")


def _ipv4_addresses_check() -> Check:
    """网卡 IPv4 检查：物理网卡拿到 169.254.x（APIPA，RFC 3927）说明 DHCP 没分到地址。

    只看物理网卡（跳过虚拟网卡、回环、以及「本地连接* N / Local Area Connection* N」
    这种 Wi-Fi Direct 虚拟适配器——它们按名字认不出来，靠名字里的 * 或 loopback/pseudo 排除）。
    """
    from . import access as access_mod

    try:
        addrs = access_mod.local_ipv4_addresses()
    except Exception:  # noqa: BLE001 - 枚举失败按读不到处理
        addrs = []
    if not addrs:
        return Check("网卡 IPv4", OK, "读不到网卡地址列表，跳过")
    apipa: list[tuple[str, str]] = []
    usable = 0
    for name, ip in addrs:
        name = str(name or "")
        low = name.lower()
        if "*" in name or "loopback" in low or "pseudo" in low:
            continue
        if access_mod._is_virtual_name(name):
            continue
        ip = str(ip or "").strip()
        if not ip or ip.startswith("127."):
            continue
        if ip.startswith("169.254."):
            apipa.append((name, ip))
        else:
            usable += 1
    if apipa:
        where = "、".join(f"{name}（{ip}）" for name, ip in apipa)
        return Check(
            "网卡 IPv4",
            WARN,
            f"{where} 拿到 169.254.x 自动私有地址（APIPA）：DHCP 没分到地址（多为 DHCP 不可达或地址池耗尽），"
            "上不了网；可试 `ipconfig /renew`（管理员），仍不行检查网线/无线与 DHCP 服务",
        )
    if usable == 0:
        return Check("网卡 IPv4", WARN, "没有可用的物理网卡 IPv4 地址")
    return Check("网卡 IPv4", OK, f"{usable} 块物理网卡有可用 IPv4（无 169.254 APIPA 地址）")


def _notify_check(store: Any | None) -> Check:
    if store is None:
        return Check("失败通知", WARN, "数据库不可用（或结构待迁移），无法读取通知配置")
    from .notify import CHANNELS, Notifier

    notifier = Notifier.from_store(store)
    if notifier.enabled:
        label = CHANNELS.get(notifier.channel, notifier.channel)
        return Check(
            "失败通知",
            OK,
            f"已配置 {label}（连续失败 {notifier.after_failures} 次起通知，恢复时也通知）",
        )
    return Check(
        "失败通知",
        WARN,
        "未配置：机器出问题时不会主动通知你"
        "（设置里选渠道填 key，或用 CAMPUSNET_NOTIFY_URL 临时启用）",
    )


def run(
    probe: bool = True, host: str = API_HOST, port: int = API_PORT
) -> list[Check]:
    """执行全部检查；probe=False 时只查本地状态，不发任何网络请求。"""
    checks = [_environment_check(), _root_check()]
    storage, store = _storage_check()
    checks.append(storage)
    if store is not None:
        checks.append(_accounts_check(store))
    checks.extend(
        [
            _lock_check(),
            _token_check(),
            _keyfile_check(),
            _bootstart_check(),
            _port_check(host, port),
            _log_check(),
            _tun_check(),
            _ncsi_check(),
            _net_services_check(),
            _ipv4_addresses_check(),
            _notify_check(store),
            _update_check(enabled=probe),
        ]
    )
    if probe and store is not None:
        checks.extend(_probe_checks(store))
    return checks


def render(checks: list[Check], *, as_json: bool = False) -> str:
    if as_json:
        return json.dumps([asdict(item) for item in checks], ensure_ascii=False, indent=2)
    lines = [
        f"[{_LABEL.get(item.status, item.status)}] {item.name}: {item.detail}"
        for item in checks
    ]
    # 检查顺序是刻意排的（先服务、后网络），不重排；但满屏几十行里 FAIL 容易被
    # 划过去，所以末尾再点名一次「哪几项要处理」。
    failed = [item.name for item in checks if item.status == FAIL]
    if failed:
        lines.append("")
        lines.append(f"需要先处理这 {len(failed)} 项：{'、'.join(failed)}")
    return "\n".join(lines)


def exit_code(checks: list[Check]) -> int:
    """只有 FAIL 才返回 1；WARN 属于「能用但要注意」，不该让脚本中断。"""
    return 1 if any(item.status == FAIL for item in checks) else 0
