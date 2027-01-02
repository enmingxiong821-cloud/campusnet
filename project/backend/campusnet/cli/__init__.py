"""命令行入口：服务、添加账号、立即检测。

按主题拆成 account / net / power / service / system 五个子模块，本文件只留
解析器与入口。`build_parser()` 用 `set_defaults(func=cmd_xxx)` 直接引用函数名，
所以下面这圈 import 不是装饰——名字必须在包命名空间里可见，少一个就启动即报错。
"""

from __future__ import annotations

import argparse
import sqlite3
import sys

from .. import __version__
from .. import discovery as discovery_mod  # noqa: F401 - 调用方与测试按 cli.discovery_mod 取，勿删
from ..paths import API_HOST, API_PORT
from .account import cmd_add, cmd_bind, cmd_cred, cmd_list, cmd_setup, cmd_token
from .net import (
    cmd_bundle,
    cmd_capport,
    cmd_check,
    cmd_curl,
    cmd_ddns,
    cmd_diagnose,
    cmd_discover,
    cmd_doctor,
    cmd_dot1x,
    cmd_egress,
    cmd_failover,
    cmd_idle_probe,
    cmd_ipv6,
    cmd_logout,
    cmd_portal_report,
    cmd_pppoe,
    cmd_profiles,
    cmd_quality,
    cmd_repair,
    cmd_speedtest,
    cmd_tune,
    cmd_update,
    cmd_usage,
    cmd_wifi,
)
from .plugin import cmd_plugin
from .power import cmd_power
from .service import (
    cmd_console,
    cmd_db_backup,
    cmd_db_restore,
    cmd_logs,
    cmd_openapi,
    cmd_serve,
)
from .system import (
    cmd_access,
    cmd_bootstart,
    cmd_events,
    cmd_menu,
    cmd_notify,
    cmd_shortcut,
)


def _port_arg(text: str) -> int:
    """--port 的 argparse 类型：只接受 1–65535 的整数（审查 cli-api-10）。

    裸 type=int 会把 -1 / 70000 放进去：ports.is_port_free 对越界值直接返回
    False，serve 于是报「端口 -1 已被占用」并建议 --port 19；console 则拼出
    http://host:-1。参数错误按 argparse 惯例打印用法并退出 2。
    """
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"端口必须是 1–65535 的整数：{text!r}") from None
    if not 1 <= value <= 65535:
        raise argparse.ArgumentTypeError(f"--port 必须在 1–65535 之间：{value}")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="campusnet", description="校园网自连：浏览器验证式自动重连工具"
    )
    parser.add_argument("--version", action="version", version=f"campusnet {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="启动 Web 控制台与自动监控")
    p_serve.add_argument("--host", default=API_HOST)
    p_serve.add_argument("--port", type=_port_arg, default=API_PORT)
    p_serve.add_argument(
        "--no-autostart", action="store_true", help="启动服务但不开启后台监控"
    )
    p_serve.add_argument(
        "--auto-shift",
        action="store_true",
        help="端口被占时自动往后找一个空闲端口",
    )
    p_serve.add_argument(
        "--tls",
        action="store_true",
        help="启用 HTTPS：没有现成证书时自动生成自签证书（database/tls/）",
    )
    p_serve.add_argument("--tls-cert", default="", help="自定义证书 PEM 路径（配合 --tls-key）")
    p_serve.add_argument("--tls-key", default="", help="自定义私钥 PEM 路径（配合 --tls-cert）")
    p_serve.set_defaults(func=cmd_serve)

    p_add = sub.add_parser("add", help="添加一个校园网账号")
    # 这四项不在 argparse 层设 required=True：--show-ssid 是个纯诊断开关，
    # 用户只想看一眼当前连的是什么网，不该被逼着提供账号密码。
    # 必填校验下移到 cmd_add，仍走 parser.error()，退出码保持 2 不变。
    p_add.add_argument("--name", default="", help="账号备注名")
    p_add.add_argument("--portal", default="", help="认证门户地址")
    p_add.add_argument("--username", default="", help="认证账号")
    p_add.add_argument("--password", default="", help="认证密码")
    p_add.add_argument("--probe", default="http://www.msftconnecttest.com/connecttest.txt")
    p_add.add_argument("--username-field", default="", help="门户表单里的账号字段名（留空自动识别）")
    p_add.add_argument("--password-field", default="", help="门户表单里的密码字段名（留空自动识别）")
    p_add.add_argument(
        "--password-mode",
        default="plain",
        choices=["plain", "base64", "md5", "md5_base64", "sha256"],
        help="密码在提交前的编码方式",
    )
    p_add.add_argument(
        "--login-mode",
        default="http",
        choices=["http", "browser", "manual", "auto", "srun", "eportal", "drcom", "ruijie", "pppoe", "dot1x"],
        help="http=表单登录；auto=自动识别门户并依次尝试；browser=真浏览器；srun=深澜；eportal=经典 ACSetting ePortal（华为 AC/旧版）；drcom=Dr.COM ePortal（含旧版无 rcn）；ruijie=锐捷 ePortal；pppoe=rasdial 宽带拨号；dot1x=802.1X 链路认证；manual=只检测不登录",
    )
    p_add.add_argument("--extra", default="", help='附加字段 JSON，如 \'{"upass":"1"}\'')
    p_add.add_argument(
        "--option",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="注入认证附加字段（可重复），如 --option R1=0 --option para=30；优先于 --extra",
    )
    p_add.add_argument(
        "--user-type",
        default="",
        help="SRUN 运营商后缀（如 cmcc/ctcc/cucc），等价于 --extra '{\"user_type\":\"...\"}'",
    )
    p_add.add_argument(
        "--wifi-ssid",
        default="",
        help=(
            "校园网 Wi-Fi 名，多个用逗号分隔。不配则跳过网络身份检查；"
            "配了以后连错网（如手机热点）会被识别出来并告警——"
            "热点同样放行探活地址，不检查的话程序会误以为已联网"
        ),
    )
    p_add.add_argument(
        "--show-ssid",
        action="store_true",
        help="打印当前连接的无线路由名，便于照着填 --wifi-ssid",
    )
    p_add.add_argument(
        "--wifi-auto-connect",
        action="store_true",
        help="配合 --wifi-ssid：不在校园网 SSID 上时从已保存的 WLAN 配置自动连回（默认关）",
    )
    p_add.add_argument(
        "--interface",
        "--iface",
        dest="interface",
        default="",
        help="绑定网卡名或本机 IPv4（HTTP 系登录/探活/注销走该网卡；留空走默认路由）",
    )
    p_add.add_argument("--max-retries", type=int, default=3)
    p_add.add_argument("--pppoe-name", default="", help="login-mode=pppoe 时的 Windows 宽带连接条目名")
    p_add.add_argument("--dot1x-interface", default="", help="login-mode=dot1x 时的有线接口名（默认自动挑一块）")
    p_add.add_argument("--dot1x-ssid", default="", help="login-mode=dot1x 时的无线 SSID（WPA2-Enterprise）")
    p_add.add_argument("--disabled", action="store_true")
    p_add.set_defaults(func=cmd_add)

    p_discover = sub.add_parser("discover", help="自动发现当前网络的门户地址与字段")
    p_discover.add_argument("--seed", default="", help="探测种子地址，留空用默认探活地址")
    p_discover.add_argument("--timeout", type=float, default=4.0)
    p_discover.add_argument("--no-scan", action="store_true", help="不扫描网关，只看种子地址")
    p_discover.set_defaults(func=cmd_discover)

    p_wifi = sub.add_parser(
        "wifi", help="有线/无线网卡总览；--scan 扫描 AP；--best/--connect 连信号最好的校园网 AP"
    )
    p_wifi.add_argument(
        "--connect",
        default=None,
        help="按 SSID 关键字连接已保存配置（如 CAMPUS；会优先挑信号最好的 AP；显式空串视为无效规则）",
    )
    p_wifi.add_argument(
        "--best",
        default=None,
        help="扫描并按信号选最佳已保存 AP 连接（SSID 关键字，逗号/空格分隔）",
    )
    p_wifi.add_argument("--scan", action="store_true", help="扫描附近 AP（SSID / BSSID / 信号 / 频段 / 信道 / 认证）")
    p_wifi.add_argument("--min-signal", type=int, default=0, help="连接/列表的最低信号百分比（默认 0）")
    p_wifi.add_argument("--no-prefer-5g", action="store_true", help="同信号时不优先 5GHz")
    p_wifi.add_argument("--json", action="store_true", help="输出 JSON")
    p_wifi.add_argument("--wait", type=float, default=30.0, help="连接后等待秒数（默认 30）")
    p_wifi.set_defaults(func=cmd_wifi)

    p_repair = sub.add_parser("repair", help="网络修复：清 DNS/ARP 缓存、重取 DHCP 租约；--reset 重置 Winsock/TCP-IP")
    p_repair.add_argument("--all", action="store_true", help="清 DNS/ARP 缓存后再重取 DHCP 租约（ipconfig /renew）")
    p_repair.add_argument("--renew", action="store_true", help="重新获取 DHCP 租约（ipconfig /renew）")
    p_repair.add_argument("--reset", action="store_true", help="重置 Winsock 与 TCP/IP 栈（需管理员，重启后生效）")
    p_repair.add_argument("--dry-run", action="store_true", help="只列出要执行的命令，不执行")
    p_repair.add_argument("--no-elevate", action="store_true", help="不自动弹 UAC 提权（默认非管理员会提权重跑）")
    p_repair.add_argument("--json", action="store_true", help="输出 JSON")
    p_repair.set_defaults(func=cmd_repair)

    p_egress = sub.add_parser(
        "egress", help="出口体检：公网 IPv4 / STUN 映射 / NAT 行为（P2P 可行性）"
    )
    p_egress.add_argument("--json", action="store_true", help="输出 JSON")
    p_egress.add_argument("--timeout", type=float, default=1.5, help="每个 STUN 服务器超时秒数（默认 1.5）")
    p_egress.add_argument(
        "--server", action="append", default=[], metavar="HOST:PORT",
        help="自定义 STUN 服务器（可重复；默认 Cloudflare/Google/Nextcloud）",
    )
    p_egress.set_defaults(func=cmd_egress)

    p_usage = sub.add_parser(
        "usage", help="会话用量：已用流量 / 在线时长 / 余额（SRUN，免凭据）"
    )
    p_usage.add_argument("--account", type=int, default=0, help="指定账号 ID，省略则查全部")
    p_usage.add_argument("--timeout", type=float, default=6.0, help="门户查询超时秒数（默认 6）")
    p_usage.add_argument(
        "--save", action="store_true", help="查询并写入采样表，跨阈值时写告警事件"
    )
    p_usage.add_argument("--history", action="store_true", help="查看历史采样（不联网）")
    p_usage.add_argument(
        "--summary", action="store_true", help="查看今日增量（按当天采样累加，不联网）"
    )
    p_usage.add_argument("--limit", type=int, default=20, help="历史条数（默认 20）")
    p_usage.add_argument("--json", action="store_true", help="输出 JSON")
    p_usage.set_defaults(func=cmd_usage)

    p_ddns = sub.add_parser("ddns", help="动态域名：把本机/出口 IPv4 写到域名 A 记录（Cloudflare / 阿里云 / DNSPod）")
    p_ddns.add_argument("--configure", action="store_true", help="保存配置（令牌加密入库）")
    p_ddns.add_argument(
        "--provider",
        default="cloudflare",
        choices=["cloudflare", "aliyun", "dnspod"],
        help="服务商：cloudflare / aliyun / dnspod",
    )
    p_ddns.add_argument(
        "--domain",
        default="",
        help="完整域名；多个用逗号分隔，如 home.example.com,ipv6.example.com",
    )
    p_ddns.add_argument(
        "--zone", default="", help="Cloudflare Zone ID；阿里云/DNSPod 填主域名（如 example.com）"
    )
    p_ddns.add_argument(
        "--key-id",
        default="",
        help="阿里云 AccessKeyId / DNSPod SecretId；也可用 CAMPUSNET_DDNS_KEY_ID",
    )
    p_ddns.add_argument(
        "--token",
        default="",
        help="Cloudflare API Token / 阿里云 AccessKeySecret / DNSPod SecretKey；建议用 CAMPUSNET_DDNS_TOKEN",
    )
    p_ddns.add_argument(
        "--source",
        default="local",
        choices=["local", "public", "interface", "api", "command"],
        help="local=默认路由 IP；public=出口公网 IP；interface=指定网卡/地址；api=自定义接口；command=执行命令",
    )
    p_ddns.add_argument(
        "--source-arg",
        default="",
        help=(
            "interface 填网卡名（如 以太网）或本机地址；api 填 http(s):// 取 IP 地址；"
            "command 填一条输出 IP 的命令，如 echo 203.0.113.5"
        ),
    )
    p_ddns.add_argument(
        "--record-type",
        default="A",
        choices=["A", "AAAA"],
        help="A=IPv4；AAAA=IPv6（取 IPv6 默认出口源地址）",
    )
    p_ddns.add_argument("--ttl", type=int, default=600, help="记录 TTL（默认 600）")
    p_ddns.add_argument("--interval", type=int, default=300, help="自动更新最小间隔秒数（默认 300）")
    p_ddns.add_argument("--disable", action="store_true", help="只保存配置但不启用自动更新")
    p_ddns.add_argument("--update", action="store_true", help="立即更新一次记录（多域名逐个更新）")
    p_ddns.add_argument("--dry-run", action="store_true", help="只显示将要写入的记录，不发请求")
    p_ddns.add_argument("--force", action="store_true", help="IP 未变也强制更新")
    p_ddns.add_argument("--json", action="store_true", help="输出 JSON")
    p_ddns.set_defaults(func=cmd_ddns)

    p_failover = sub.add_parser(
        "failover", help="双网卡主备：查看出口、探测、按接口度量切换默认路由"
    )
    fo = p_failover.add_mutually_exclusive_group()
    fo.add_argument("--status", action="store_true", help="只查看出口（默认行为）")
    # 审查 review8 cli-api-7：默认值改用 None——--switch '' 与「没给 --switch」必须可分，
    # 显式空串/空白由 cmd_failover 按参数错退 2，不再落到只读 status 分支。
    fo.add_argument("--switch", default=None, metavar="网卡|IP", help="切到指定网卡（名称或本机 IPv4）")
    fo.add_argument("--auto", action="store_true", help="按 --primary/--backup 探测结果自动选主/备")
    fo.add_argument("--restore", action="store_true", help="按切换前保存的度量恢复")
    fo.add_argument(
        "--advice",
        action="store_true",
        help="双链路体检（只读）：当前默认出口、TUN 接管与能否叠加带宽",
    )
    p_failover.add_argument("--primary", default="", help="自动模式的主用网卡名关键字")
    p_failover.add_argument("--backup", default="", help="自动模式的备用网卡名关键字")
    p_failover.add_argument("--probe", action="store_true", help="状态模式：逐个绑定源 IP 做 TCP 探测")
    p_failover.add_argument("--target", default="www.baidu.com:443", metavar="HOST:PORT", help="探测目标")
    p_failover.add_argument("--all", action="store_true", help="包含虚拟网卡（VPN/TUN）")
    p_failover.add_argument("--no-demote", action="store_true", help="切换时只降目标度量，不抬高其它网卡")
    p_failover.add_argument("--dry-run", action="store_true", help="只打印将执行的 netsh 命令")
    p_failover.add_argument("--no-elevate", action="store_true", help="不自动弹 UAC 提权")
    p_failover.add_argument("--json", action="store_true", help="输出 JSON")
    p_failover.set_defaults(func=cmd_failover)

    p_ipv6 = sub.add_parser("ipv6", help="IPv6 体检：本地地址 / 出口 / 连通性；--speed 强制走 IPv6 测速")
    p_ipv6.add_argument("--speed", action="store_true", help="再强制走 IPv6 测一次速（结果记入测速历史）")
    p_ipv6.add_argument("--streams", type=int, default=4, help="并发流数（默认 4）")
    p_ipv6.add_argument("--seconds", type=float, default=6.0, help="限时秒数（默认 6）")
    p_ipv6.add_argument("--json", action="store_true", help="输出 JSON")
    p_ipv6.set_defaults(func=cmd_ipv6)

    p_list = sub.add_parser("list", help="列出已配置账号")
    p_list.set_defaults(func=cmd_list)

    p_bind = sub.add_parser("bind", help="账号绑定网卡（多网卡多拨）；不带参数列出全部")
    p_bind.add_argument("account", nargs="?", type=int, default=0, help="账号 ID；省略则列出全部")
    p_bind.add_argument(
        "interface",
        nargs="?",
        default=None,
        help="网卡名（支持子串）或本机 IPv4；省略只查看",
    )
    p_bind.add_argument("--clear", action="store_true", help="解绑，恢复默认路由")
    p_bind.set_defaults(func=cmd_bind)

    p_check = sub.add_parser("check", help="立即探活（必要时自动登录）")
    p_check.add_argument("--account", type=int, default=0, help="指定账号 ID，省略则检查全部")
    p_check.add_argument("--headful", action="store_true", help="浏览器模式下显示窗口")
    p_check.add_argument(
        "--force-login",
        action="store_true",
        help="探活已放行也强制执行一次真实登录（需配合 --account），用于验证门户登录链路",
    )
    p_check.set_defaults(func=cmd_check)

    p_logout = sub.add_parser(
        "logout",
        help="主动注销当前会话（按登录方式调门户注销接口），默认暂停自动重连 10 分钟",
    )
    p_logout.add_argument("--account", type=int, default=0, help="账号 ID；只有一个账号时可省略")
    p_logout.add_argument("--all", action="store_true", help="注销所有启用账号")
    p_logout.add_argument(
        "--pause",
        type=int,
        default=600,
        help="注销后暂停自动重连的秒数（默认 600；0 表示不暂停）",
    )
    p_logout.add_argument(
        "--resume",
        action="store_true",
        help="只清除暂停、恢复自动重连（不发送注销请求）",
    )
    p_logout.add_argument("--json", action="store_true", help="输出 JSON")
    p_logout.set_defaults(func=cmd_logout)

    p_events = sub.add_parser("events", help="查看最近事件日志")
    p_events.add_argument("--limit", type=int, default=50)
    p_events.set_defaults(func=cmd_events)

    p_token = sub.add_parser("token", help="查看局域网 Web 控制台令牌")
    p_token.set_defaults(func=cmd_token)

    p_boot = sub.add_parser("bootstart", help="查看 / 安装 / 卸载开机自启动")
    boot_sub = p_boot.add_subparsers(dest="bootstart_action", required=True)
    p_boot_status = boot_sub.add_parser("status", help="查看当前是否已注册开机自启动")
    p_boot_status.set_defaults(func=cmd_bootstart)
    p_boot_install = boot_sub.add_parser("install", help="注册开机自启动")
    p_boot_install.add_argument("--host", default=API_HOST)
    p_boot_install.add_argument("--port", type=int, default=API_PORT)
    p_boot_install.add_argument(
        "--mode",
        choices=["auto", "task"],
        default="auto",
        help=(
            "auto=平台默认载体（Windows 为「登录后」启动）；"
            "task=Windows 计划任务（开机触发，无需登录即可认证）"
        ),
    )
    p_boot_install.set_defaults(func=cmd_bootstart)
    p_boot_uninstall = boot_sub.add_parser("uninstall", help="移除开机自启动")
    p_boot_uninstall.set_defaults(func=cmd_bootstart)
    p_boot_verify = boot_sub.add_parser("verify", help="自证「无需登录即运行」是否真的生效")
    p_boot_verify.set_defaults(func=cmd_bootstart)

    p_doctor = sub.add_parser(
        "doctor", help="一键自检：端口、数据库、令牌、自启动、探活"
    )
    p_doctor.add_argument(
        "--no-probe", action="store_true", help="跳过真实探活，只查本地状态"
    )
    p_doctor.add_argument(
        "--power", action="store_true", help="改为电源体检（远程开关机前置条件）"
    )
    p_doctor.add_argument("--json", action="store_true", help="输出 JSON，便于脚本判断")
    p_doctor.set_defaults(func=cmd_doctor)

    p_notify = sub.add_parser("notify", help="发送一条测试通知（校验 webhook 配置）")
    p_notify.add_argument("--url", default="", help="临时覆盖配置里的 webhook 地址")
    p_notify.set_defaults(func=cmd_notify)

    p_cred = sub.add_parser("cred", help="导出/导入账号凭据（换机、重装系统用）")
    cred_sub = p_cred.add_subparsers(dest="cred_action", required=True)
    p_cred_export = cred_sub.add_parser("export", help="导出口令保护的凭据文件")
    p_cred_export.add_argument("--out", default="campusnet-credentials.json")
    p_cred_export.add_argument("--force", action="store_true", help="覆盖已存在的文件")
    p_cred_export.add_argument(
        "--passphrase-file", default="", help="从文件读口令（脚本/无人值守用）"
    )
    p_cred_export.set_defaults(func=cmd_cred)
    p_cred_import = cred_sub.add_parser("import", help="从凭据文件恢复账号")
    p_cred_import.add_argument("--file", required=True)
    p_cred_import.add_argument(
        "--dry-run", action="store_true", help="只报告会做什么，不写数据库"
    )
    p_cred_import.add_argument("--passphrase-file", default="")
    p_cred_import.set_defaults(func=cmd_cred)

    p_power = sub.add_parser("power", help="关机 / 重启 / 发送 WOL 唤醒包")
    power_sub = p_power.add_subparsers(dest="power_action", required=True)
    for action, action_help in (("off", "关机"), ("reboot", "重启")):
        p_power_action = power_sub.add_parser(action, help=action_help)
        p_power_action.add_argument("--delay", type=int, default=0, help="延迟秒数")
        p_power_action.add_argument(
            "--dry-run", action="store_true", help="只打印将要执行的命令"
        )
        p_power_action.set_defaults(func=cmd_power)
    p_power_wake = power_sub.add_parser("wake", help="发送 WOL 魔术包唤醒另一台机器")
    p_power_wake.add_argument("--mac", default="", help="目标网卡 MAC")
    p_power_wake.add_argument("--broadcast", default="255.255.255.255")
    p_power_wake.add_argument("--port", type=int, default=9)
    p_power_wake.add_argument(
        "--relay", default="", help="经远端 WOL 中继发送（如 http://nas:8787），用于跨路由器唤醒"
    )
    p_power_wake.add_argument(
        "--relay-token", default="", help="中继令牌；留空读 CAMPUSNET_RELAY_TOKEN"
    )
    p_power_wake.add_argument("--relay-timeout", type=float, default=8.0)
    p_power_wake.set_defaults(func=cmd_power)

    p_power_relay = power_sub.add_parser(
        "relay", help="在常开设备上启动 WOL 中继（NAS / 小主机），供外网跨路由器唤醒"
    )
    p_power_relay.add_argument("--host", default="0.0.0.0", help="监听地址（默认 0.0.0.0）")
    p_power_relay.add_argument("--port", type=int, default=8787, help="监听端口（默认 8787）")
    p_power_relay.add_argument(
        "--token", default="", help="访问令牌；留空读 CAMPUSNET_RELAY_TOKEN"
    )
    p_power_relay.add_argument(
        "--allow-mac",
        action="append",
        default=[],
        help="只允许唤醒这些 MAC（可重复）；留空允许令牌持有者唤醒任意 MAC",
    )
    p_power_relay.set_defaults(func=cmd_power)

    p_power_prep = power_sub.add_parser(
        "prep", help="电源体检：远程开关机的前置条件逐项检查"
    )
    p_power_prep.add_argument("--fix", action="store_true", help="尝试自动修复可修复项")
    p_power_prep.add_argument(
        "--yes", action="store_true", help="配合 --fix，跳过确认直接执行"
    )
    p_power_prep.add_argument("--json", action="store_true", help="输出 JSON，便于脚本判断")
    p_power_prep.set_defaults(func=cmd_power)

    p_console = sub.add_parser("console", help="在默认浏览器里打开控制台")
    p_console.add_argument("--host", default="127.0.0.1")
    p_console.add_argument("--port", type=_port_arg, default=API_PORT)
    p_console.add_argument(
        "--tls", action="store_true", help="服务以 https 启动时用，打开 https:// 地址"
    )
    p_console.set_defaults(func=cmd_console)

    p_logs = sub.add_parser("logs", help="查看运行日志的位置与最近内容")
    p_logs.add_argument("--lines", type=int, default=20)
    p_logs.set_defaults(func=cmd_logs)

    p_access = sub.add_parser("access", help="查看手机 / 平板访问控制台需要的信息")
    # 默认 None：不传就不知道服务是怎么起的，也就不能断言「只监听本机」。
    p_access.add_argument(
        "--host",
        default=None,
        help="服务启动时用的 --host；只在明确绑回环时提示手机访问不了",
    )
    p_access.add_argument("--port", type=_port_arg, default=API_PORT)
    p_access.add_argument(
        "--guide",
        action="store_true",
        help="输出远程接入三步向导（含 Tailscale 状态检测）",
    )
    p_access.set_defaults(func=cmd_access)

    p_shortcut = sub.add_parser("shortcut", help="在桌面生成一个「校园网自连」菜单快捷方式")
    p_shortcut.add_argument("--dir", default="", help="输出目录（默认桌面）")
    p_shortcut.add_argument(
        "--platform", default="", help="强制平台（测试用）：windows/darwin/linux"
    )
    p_shortcut.set_defaults(func=cmd_shortcut)

    p_setup = sub.add_parser("setup", help="一键配置：环境检查 + 快捷方式 + 自检")
    p_setup.add_argument(
        "--with-browser",
        action="store_true",
        help="顺带安装 Playwright 与 Chromium（仅浏览器登录模式需要，约几百 MB）",
    )
    p_setup.add_argument(
        "--no-shortcut", action="store_true", help="不生成桌面快捷方式"
    )
    p_setup.set_defaults(func=cmd_setup)

    p_menu = sub.add_parser("menu", help="交互式主菜单（桌面快捷方式指向它）")
    p_menu.set_defaults(func=cmd_menu)

    p_profiles = sub.add_parser("profiles", help="查看 / 校验门户适配规则")
    p_profiles.add_argument(
        "--dir",
        default="",
        help="只看某个规则目录（默认内置目录 + CAMPUSNET_PROFILES_DIR）",
    )
    p_profiles.add_argument("--validate", action="store_true", help="逐条校验规则文件")
    p_profiles.set_defaults(func=cmd_profiles)

    p_openapi = sub.add_parser("openapi", help="输出控制台 API 的 OpenAPI 契约")
    p_openapi.add_argument("--out", default="", help="写到文件（默认打印到终端）")
    p_openapi.set_defaults(func=cmd_openapi)

    p_report = sub.add_parser(
        "portal-report", help="导出门户 fixture（已脱敏）或离线回放"
    )
    p_report.add_argument("--url", default="", help="门户地址（未认证状态下抓取）")
    p_report.add_argument(
        "--from-file", default="", help="从本地保存的 HTML 生成 fixture（不联网）"
    )
    p_report.add_argument(
        "--out", default="", help="输出路径（默认 _tmp/portal-report.html）"
    )
    p_report.add_argument("--replay", default="", help="回放已有 fixture，不抓取也不写文件")
    p_report.set_defaults(func=cmd_portal_report)

    p_quality = sub.add_parser(
        "quality", help="网络质量：延迟 / 抖动 / 丢包 / DNS / 门户往返采样与历史"
    )
    p_quality.add_argument("--json", action="store_true", help="输出 JSON")
    # 审查 review8 cli-api-5：默认值是 None 而不是 0——显式 --history 0 以前被当成假，
    # 落进采样分支去真实探测并写库；现在 0/负数由 cmd_quality 按参数错退 2。
    p_quality.add_argument("--history", type=int, default=None, help="只看最近 N 条历史，不重新采样")
    p_quality.add_argument(
        "--watch",
        type=int,
        default=0,
        help="每 N 秒持续采样（最小 5 秒；0=只采样一次，负数报参数错），Ctrl+C 结束；配合 --json 时每行输出一条 JSON（NDJSON）",
    )
    p_quality.set_defaults(func=cmd_quality)

    p_speedtest = sub.add_parser("speedtest", help="多线程并发测速（下行吞吐 Mbps）")
    p_speedtest.add_argument("--url", default="", help="自定义下载源（默认依次尝试内置测速源）")
    p_speedtest.add_argument("--streams", type=int, default=4, help="并发流数（默认 4）")
    p_speedtest.add_argument("--seconds", type=float, default=6.0, help="限时秒数（默认 6）")
    p_speedtest.add_argument(
        "--max",
        dest="max",
        action="store_true",
        help="榨干模式：并发流 4→8→16 逐档加码，直到吞吐不再上涨（单连接被限速时更接近链路天花板）",
    )
    p_speedtest.add_argument(
        "--multi",
        action="store_true",
        help="多源并发聚合：并发流轮询摊到多个镜像，吞吐相加（可与 --max 同用）",
    )
    p_speedtest.add_argument(
        "--bufferbloat",
        action="store_true",
        help="测 bufferbloat：空载 ping 网关 → 边下载边 ping，给出延迟增量与 A–F 分级",
    )
    p_speedtest.add_argument(
        "--bloat-upload",
        action="store_true",
        help="配合 --bufferbloat：再测一轮上行负载（下载、上传取延迟增量更差的一边评级）",
    )
    p_speedtest.add_argument("--json", action="store_true", help="输出 JSON")
    p_speedtest.add_argument("--bind", default="", metavar="网卡|IP", help="把测速绑到指定网卡（名字或本机 IPv4）的源地址上")
    p_speedtest.add_argument(
        "--per-interface", action="store_true", help="每块物理网卡各绑源 IP 测一遍，比较各出口吞吐"
    )
    p_speedtest.add_argument("--ipv6", action="store_true", help="强制走 IPv6（只解析 AAAA）测速")
    p_speedtest.add_argument("--upload", action="store_true", help="测上行（POST 灌数据到上传端点，默认 Cloudflare __up）")
    p_speedtest.add_argument("--both", action="store_true", help="先测下行再测上行，两条都给")
    p_speedtest.add_argument("--history", action="store_true", help="列出最近测速记录（--limit 控制条数）")
    p_speedtest.add_argument("--limit", type=int, default=20, help="--history 显示的条数（默认 20）")
    p_speedtest.add_argument("--clear-history", action="store_true", help="清空测速历史")
    p_speedtest.set_defaults(func=cmd_speedtest)

    p_tune = sub.add_parser(
        "tune", help="网速体检；--fix 应用系统调优，--restore 一键恢复默认"
    )
    p_tune.add_argument("--fix", action="store_true", help="应用提速设置（需管理员；非管理员会自动弹 UAC 提权重跑）")
    p_tune.add_argument("--dns", action="store_true", help="配合 --fix：同时把 DNS 换成实测最快的公网 DNS")
    p_tune.add_argument("--max", dest="max", action="store_true", help="配合 --fix/--restore：激进档（关网卡节能、关延迟 ACK/Nagle）")
    p_tune.add_argument("--restore", action="store_true", help="恢复 Windows 默认网络设置")
    p_tune.add_argument("--no-elevate", action="store_true", help="不自动弹 UAC 提权，只在当前权限下执行")
    p_tune.add_argument("--dry-run", action="store_true", help="只打印将执行的命令，不改系统")
    p_tune.add_argument("--json", action="store_true", help="输出 JSON")
    p_tune.set_defaults(func=cmd_tune)

    p_diag = sub.add_parser("diagnose", help="离线原因分层（只读）；--mtu 追加路径 MTU 探测")
    p_diag.add_argument("--probe-url", default="", help="只诊断指定探针地址；留空用默认探针")
    p_diag.add_argument("--mtu", action="store_true", help="追加 RFC 1191 路径 MTU 二分探测")
    p_diag.add_argument("--target", default="", help="MTU 探测目标（默认默认网关）")
    p_diag.add_argument("--json", action="store_true", help="输出 JSON")
    p_diag.set_defaults(func=cmd_diagnose)

    p_capport = sub.add_parser(
        "capport", help="查询 RFC 8908 Captive Portal API（RFC 8910 option 114 的 API 端）"
    )
    p_capport.add_argument("--url", required=True, help="captive portal API 地址（返回 capport+json）")
    p_capport.add_argument("--timeout", type=float, default=6.0, help="超时秒数（默认 6）")
    p_capport.add_argument("--insecure", action="store_true", help="HTTPS 不校验证书（自签证书）")
    p_capport.add_argument("--json", action="store_true", help="输出 JSON")
    p_capport.set_defaults(func=cmd_capport)

    p_idle = sub.add_parser(
        "idle-probe", help="空闲超时阶梯探测：等 N 秒探活一次，测出会话空闲多久掉线"
    )
    p_idle.add_argument("--account", type=int, default=0, help="账号 ID；只有一个账号时可省略")
    p_idle.add_argument("--start", type=int, default=1800, help="首轮等待秒数（默认 1800）")
    p_idle.add_argument("--step", type=int, default=900, help="每轮增加秒数（默认 900）")
    p_idle.add_argument("--factor", type=float, default=1.0, help="每轮乘数（默认 1.0）")
    p_idle.add_argument("--max-wait", type=int, default=10800, help="最大等待秒数（默认 10800）")
    p_idle.add_argument("--json", action="store_true", help="输出 JSON")
    p_idle.set_defaults(func=cmd_idle_probe)

    p_curl = sub.add_parser(
        "curl", help="从浏览器 Copy as cURL 抓取登录请求，生成抓包回放模板"
    )
    p_curl.add_argument("--file", default="", help="cURL 文本文件（- 表示从 stdin 读）")
    p_curl.add_argument("--text", default="", help="直接传入 cURL 文本")
    p_curl.add_argument("--account", type=int, default=0, help="配合 --apply：写入哪个账号")
    p_curl.add_argument("--apply", action="store_true", help="把解析结果写入账号（需要 --account）")
    p_curl.add_argument("--username", default="", help="抓包里的账号明文（省略用账号里的 username）")
    p_curl.add_argument("--password", default="", help="抓包里的密码明文（省略用账号里的密码）")
    p_curl.add_argument("--username-field", default="", help="手动指定账号字段名")
    p_curl.add_argument("--password-field", default="", help="手动指定密码字段名")
    p_curl.add_argument("--json", action="store_true", help="输出 JSON")
    p_curl.set_defaults(func=cmd_curl)

    p_update = sub.add_parser(
        "update", help="检查并下载最新 Release（按平台挑资产，校验 sha256）"
    )
    p_update.add_argument("--check", action="store_true", help="只检查版本（默认行为）")
    p_update.add_argument(
        "--download", nargs="?", const=".", default="", metavar="DIR",
        help="下载匹配当前平台的资产到 DIR（默认当前目录）",
    )
    p_update.add_argument("--asset", default="", help="按名字子串指定资产（如 .zip / windows）")
    p_update.add_argument("--timeout", type=float, default=15.0, help="请求超时秒数（默认 15）")
    p_update.add_argument("--json", action="store_true", help="输出 JSON")
    p_update.set_defaults(func=cmd_update)

    p_bundle = sub.add_parser(
        "bundle", help="生成故障排查包 zip（doctor + 事件 + 脱敏设置 + 日志尾部）"
    )
    p_bundle.add_argument("--out", default="campusnet-bundle.zip", help="输出 zip 路径")
    p_bundle.add_argument("--events", type=int, default=100, help="带最近 N 条事件（默认 100）")
    p_bundle.add_argument("--lines", type=int, default=400, help="每份日志带最后 N 行（默认 400）")
    p_bundle.add_argument("--json", action="store_true", help="输出 JSON")
    p_bundle.set_defaults(func=cmd_bundle)

    p_db_backup = sub.add_parser("db-backup", help="把数据库完整备份到指定文件（审查 storage-config-11）")
    p_db_backup.add_argument("--out", required=True, help="备份文件路径（如 campusnet-backup.db）")
    p_db_backup.add_argument("--source", default="", help="要备份的数据库（默认当前库）")
    p_db_backup.set_defaults(func=cmd_db_backup)

    p_db_restore = sub.add_parser("db-restore", help="用备份文件恢复数据库（先停服务）")
    p_db_restore.add_argument("file", help="备份文件路径")
    p_db_restore.add_argument("--target", default="", help="恢复到哪个库（默认当前库）")
    p_db_restore.set_defaults(func=cmd_db_restore)

    p_plugin = sub.add_parser("plugin", help="插件扩展点：列出与手动执行")
    plugin_sub = p_plugin.add_subparsers(dest="plugin_action", required=True)
    p_plugin_list = plugin_sub.add_parser("list", help="列出插件与清单错误")
    p_plugin_list.add_argument("--json", action="store_true", help="输出 JSON")
    p_plugin_list.set_defaults(func=cmd_plugin)
    p_plugin_run = plugin_sub.add_parser("run", help="手动执行一个插件")
    p_plugin_run.add_argument("name", help="插件名")
    p_plugin_run.add_argument("--payload", default="{}", help="传给插件的 JSON 对象")
    p_plugin_run.add_argument("--json", action="store_true", help="输出 JSON")
    p_plugin_run.set_defaults(func=cmd_plugin)

    p_dot1x = sub.add_parser("dot1x", help="802.1X 接入：有线 netsh lan / 无线 WPA2-Enterprise")
    d1 = p_dot1x.add_mutually_exclusive_group()
    d1.add_argument("--lan", default="", help="有线接口名（如 以太网）：装 PEAP 配置 + 写凭据 + 重连")
    d1.add_argument("--wlan", default="", help="无线 SSID：装 WPA2-Enterprise 配置 +（给了 --user 就）写 EAP 凭据 + 发起连接")
    d1.add_argument("--status", action="store_true", help="列出有线接口（netsh lan show interfaces）")
    p_dot1x.add_argument("--profile", default="", help="配置名（有线默认 campusnet；无线默认取 SSID）")
    p_dot1x.add_argument("--user", default="", help="802.1X 账号（有线必填）")
    p_dot1x.add_argument("--password", default="", help="802.1X 密码")
    p_dot1x.set_defaults(func=cmd_dot1x)

    p_pppoe = sub.add_parser("pppoe", help="PPPoE 宽带拨号：建条目 / rasdial 拨号 / 断开 / 状态")
    p_pppoe.add_argument("--name", default="", help="Windows 宽带连接条目名")
    p_pppoe.add_argument("--user", default="", help="宽带账号")
    p_pppoe.add_argument("--password", default="", help="宽带密码")
    p_pppoe.add_argument("--create", action="store_true", help="在当前用户电话簿建 PPPoE 条目（--name/--user/--password）")
    p_pppoe.add_argument("--delete", action="store_true", help="删除该宽带条目")
    p_pppoe.add_argument("--list", action="store_true", help="列出电话簿里的宽带条目")
    p_pppoe.add_argument("--disconnect", action="store_true", help="断开该宽带连接")
    p_pppoe.add_argument("--status", action="store_true", help="查看当前宽带连接状态")
    p_pppoe.set_defaults(func=cmd_pppoe)

    return parser


# 当前这次 CLI 调用的参数。menu 等内部入口走 cli.main(["tune", "--fix"])，
# 进程的 sys.argv 还是启动菜单时的 ["utils/run.py", "menu"]；提权重放
# （_relaunch_elevated）必须重放这次调用的命令而不是进程 argv。
_ACTIVE_ARGV: list[str] = []


def active_argv() -> list[str]:
    """本次 CLI 调用的参数列表；没有经 main() 进入时退回 sys.argv[1:]。"""
    if _ACTIVE_ARGV:
        return list(_ACTIVE_ARGV)
    return list(sys.argv[1:])


def _db_path_related(exc: BaseException) -> bool:
    """异常是否发生在数据库路径上（审查 fix-regressions-5）。

    只用来决定要不要补一句「数据库路径」提示，不再把任何 RuntimeError/OSError
    都说成「数据库文件损坏」。命中条件：异常文本提到数据库（如 init_db 的
    「数据库版本过高」、restore 的「数据库已还原，但旧 WAL 删不掉」），或
    OSError 的 filename 就是 CAMPUSNET_DB 路径本身/其上级目录（如 mkdir 失败）。
    """
    if "数据库" in str(exc):
        return True
    filename = getattr(exc, "filename", None)
    if not filename:
        return False
    try:
        from pathlib import Path

        from ..paths import db_path

        failed = Path(str(filename)).resolve()
        db = db_path().resolve()
    except (OSError, ValueError, RuntimeError):
        return False
    return failed == db or failed in db.parents


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    raw = list(sys.argv[1:] if argv is None else argv)
    _ACTIVE_ARGV[:] = raw
    try:
        try:
            args = parser.parse_args(raw)
            return int(args.func(args))
        except sqlite3.DatabaseError as exc:
            # 审查 storage-config-11：库文件损坏时 Store() 抛裸的 DatabaseError，
            # 以前 CLI 直接甩 traceback。给一句话结论 + 恢复入口，退出码 1。
            print(
                f"数据库文件损坏或无法打开：{exc}\n"
                "        若同目录下有 -wal / -shm 文件请一并保留（可能还能恢复）；"
                "可先跑 doctor 看完整性结论，或用 `python utils/run.py db-restore <备份文件>` 从备份恢复。",
                file=sys.stderr,
            )
            return 1
        except (RuntimeError, OSError) as exc:
            # 审查 fix-regressions-5：review6 把 RuntimeError/OSError 也并进上面的
            # 「数据库文件损坏」文案，导致 restore 已成功但清 WAL 失败、密钥权限
            # 失败（KeyPermissionError）、其它命令的 OSError 全被误诊成库损坏并
            # 指向 db-restore。现在只如实报异常类型与原文（退出码仍 1），仅当确实
            # 发生在数据库路径上时补一句路径提示——不说损坏、不指向 db-restore。
            print(f"错误：{type(exc).__name__}: {exc}", file=sys.stderr)
            if _db_path_related(exc):
                print(
                    "        （这是数据库路径/文件相关错误：请检查 CAMPUSNET_DB 指向的路径"
                    "是否存在且可写、或数据库版本是否高于当前支持版本；"
                    "可先跑 doctor 看完整性结论。）",
                    file=sys.stderr,
                )
            return 1
    finally:
        _ACTIVE_ARGV[:] = []


if __name__ == "__main__":
    raise SystemExit(main())
