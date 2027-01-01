"""账号与凭据：添加/查看账号、服务令牌、口令文件、凭据导出导入。"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ..paths import db_path, stdout_ready
from ..storage import Account, Store
from ..urlsafe import safe_urlsplit

#: SQLite INTEGER 的上界；账号 ID 超过它时 sqlite3 绑参直接抛 OverflowError。
MAX_ACCOUNT_ID = 2**63 - 1


def account_id_error(value: int) -> str | None:
    """账号 ID 的 CLI 统一边界（审查 cli-api-11）：0..2^63-1，越界返回中文说明。"""
    if value < 0 or value > MAX_ACCOUNT_ID:
        return f"账号 ID 超出范围（0..{MAX_ACCOUNT_ID}）：{value}"
    return None


def _interface_error(interface: str) -> str | None:
    """网卡名校验：与 credentials.validate_account / API 的约束同口径。

    审查 cli-api-12：cmd_bind 直接写账号 interface 曾绕过这道校验。
    """
    if len(interface) > 64 or any(ch in interface for ch in "\r\n\t"):
        return "网卡名不合法（最多 64 字符，不含控制字符）"
    return None


def cmd_add(args: argparse.Namespace) -> int:
    stdout_ready()

    # --show-ssid 必须早于 Store()：Store 构造会 mkdir 并建表，
    # 而这是个纯诊断开关，用户在「还没决定配不配 SSID」时就想看一眼当前
    # 连的是什么网，不该为此先在磁盘上落一个数据库文件。
    if getattr(args, "show_ssid", False):
        from .. import wifi as wifi_mod

        print(f"当前 Wi-Fi：{wifi_mod.current_ssid() or '(未连接无线网)'}")
        return 0

    # 补回 argparse 层撤掉的必填校验。SystemExit(2) 与 argparse 自身的
    # 参数错误保持同一个退出码，脚本里的 set -e 判断才不会失效。
    # pppoe / dot1x 不走 Web 门户：--portal 可以不给
    link_mode = getattr(args, "login_mode", "http") in ("pppoe", "dot1x")
    required = [
        ("--name", args.name),
        ("--username", args.username),
        ("--password", args.password),
    ]
    if not link_mode:
        required.insert(1, ("--portal", args.portal))
    missing = [flag for flag, value in required if not value]
    if missing:
        print(
            f"campusnet add: error: the following arguments are required: {', '.join(missing)}",
            file=sys.stderr,
        )
        raise SystemExit(2)

    # 审查 P3-31：字段约束与 server._account_from_payload 对齐。CLI 以前只查非空，
    # 会把 API 直接 400 拒绝的坏账号写进库（非 http 门户、非法探活地址、超长网卡名、
    # max_retries 越界），用户以为配好了，监控每轮探活/登录时才失败。
    name = str(args.name or "").strip()
    portal = str(args.portal or "").strip()
    probe = str(args.probe or "").strip()
    username = str(args.username or "").strip()
    interface = str(getattr(args, "interface", "") or "").strip()
    username_field = str(args.username_field or "").strip()
    pw_field = str(args.password_field or "").strip()
    if not name:
        print("campusnet add: error: 账号名称不能为空", file=sys.stderr)
        return 2
    if not username:
        print("campusnet add: error: 认证账号不能为空", file=sys.stderr)
        return 2
    # 审查 cli-api-8：密码不能只判原文非空——纯空白与 API 同口径按「没提供」处理，
    # 不能把 '   ' 当真实密码入库（非空白值保留原文，不 strip，避免改动真实密码）。
    password_value = str(args.password or "")
    if not password_value.strip():
        print("campusnet add: error: 认证密码不能为空", file=sys.stderr)
        return 2
    # 审查 cli-api-2：纯空白 --portal 在 strip 后要按空值拒绝（API 同值 400），
    # 不能因为上面 required 判的是非空原文就跳过整段格式校验、静默入库。
    if not link_mode and not portal:
        print("campusnet add: error: 门户地址不能为空", file=sys.stderr)
        return 2
    if portal:
        try:
            portal_parts = safe_urlsplit(portal)
        except ValueError:
            print("campusnet add: error: 门户地址格式不合法", file=sys.stderr)
            return 2
        if portal_parts.scheme not in ("http", "https") or not portal_parts.netloc:
            # 审查 cli-api-7：与 API / validate_account 对齐，补上 netloc 检查
            # （"http:" / "http://" 这种没有主机的地址以前能入库）。
            print(
                "campusnet add: error: 门户地址必须是 http:// 或 https:// 开头的绝对地址",
                file=sys.stderr,
            )
            return 2
    if probe:
        try:
            probe_parts = safe_urlsplit(probe)
        except ValueError:
            print("campusnet add: error: 探活地址格式不合法", file=sys.stderr)
            return 2
        if probe_parts.scheme not in ("http", "https") or not probe_parts.netloc:
            print(
                "campusnet add: error: 探活地址必须是 http(s):// 开头的绝对地址",
                file=sys.stderr,
            )
            return 2
    interface_err = _interface_error(interface)
    if interface_err:
        print(f"campusnet add: error: {interface_err}", file=sys.stderr)
        return 2
    if not 1 <= int(args.max_retries) <= 20:
        print("campusnet add: error: --max-retries 应在 1–20 之间", file=sys.stderr)
        return 2

    extra: dict[str, str] = {}
    if args.extra:
        try:
            parsed = json.loads(args.extra)
        except json.JSONDecodeError as exc:
            print(f"--extra 不是合法 JSON: {exc}", file=sys.stderr)
            return 2
        if not isinstance(parsed, dict):
            # 之前直接 json.loads 后 setdefault：传 `[]` / `"x"` 会 AttributeError
            # 甩一整段 traceback，用户看不出是自己参数写错了。
            print("--extra 必须是 JSON 对象，例如 '{\"upass\":\"1\"}'", file=sys.stderr)
            return 2
        # 审查 cli-api-11：与 server._account_from_payload 同口径——键和值都必须是
        # 字符串；数字/嵌套对象以前被 str() 强转成 '1' / "{'a': 2}" 落库。
        if any(not isinstance(key, str) or not isinstance(value, str) for key, value in parsed.items()):
            print("--extra 的键和值都必须是字符串，例如 '{\"upass\":\"1\"}'", file=sys.stderr)
            return 2
        extra = dict(parsed)

    # --option KEY=VALUE 逃生舱：任意附加字段直接注入，优先于 --extra。
    # 旧式 Dr.COM 的 R1/R3/para 这类学校特有字段不用再手写一长串 JSON。
    for item in getattr(args, "option", []) or []:
        if "=" not in item:
            print(f"--option 需要 KEY=VALUE 形式，收到 {item!r}", file=sys.stderr)
            return 2
        key, value = item.split("=", 1)
        key = key.strip()
        if not key:
            print("--option 的 KEY 不能为空", file=sys.stderr)
            return 2
        extra[key] = value

    # wifi_ssid 走 extra_fields 而不是 Account 新字段：
    # schema 已定型，加字段要动建表与迁移，而 SSID 本就是零散配置。
    # 显式 --extra 优先，留给需要同时改多个键的场景。
    if getattr(args, "user_type", ""):
        extra.setdefault("user_type", args.user_type)
    if args.wifi_ssid:
        extra.setdefault("wifi_ssid", args.wifi_ssid)
    if getattr(args, "wifi_auto_connect", False):
        extra.setdefault("wifi_auto_connect", "1")
    if getattr(args, "pppoe_name", ""):
        extra.setdefault("pppoe_name", args.pppoe_name)
    if getattr(args, "dot1x_interface", ""):
        extra.setdefault("dot1x_interface", args.dot1x_interface)
    if getattr(args, "dot1x_ssid", ""):
        extra.setdefault("dot1x_ssid", args.dot1x_ssid)

    # Store() 放在所有参数校验之后：--extra 写错不该先在磁盘上落一个空库。
    account = Account(
        name=name,
        portal_url=portal,
        # 空探活地址与 API 一致回落到默认探活地址，不落空串。
        probe_url=probe or "http://www.msftconnecttest.com/connecttest.txt",
        username=username,
        password=password_value,
        username_field=username_field,
        password_field=pw_field,
        password_mode=args.password_mode,
        login_mode=args.login_mode,
        interface=interface,
        extra_fields=extra,
        max_retries=args.max_retries,
        enabled=not args.disabled,
    )
    # 审查 cli-api-2：入库前走与 API / 凭据导入共用的 validate_account，
    # CLI 不能再静默写入 API 明确 400 拒绝的坏账号。
    from ..credentials import validate_account

    account_error = validate_account(account)
    if account_error:
        print(f"campusnet add: error: {account_error}", file=sys.stderr)
        return 2
    store = Store()
    new_id = store.add_account(account)
    store.add_event(f"命令行新增账号 {account.name}", level="info", stage="cli", account_id=new_id)
    print(f"已添加账号 #{new_id} {account.name}")
    return 0


def cmd_list(_: argparse.Namespace) -> int:
    stdout_ready()
    store = Store()
    accounts = store.list_accounts()
    if not accounts:
        print("还没有账号，用 `python utils/run.py add` 添加。")
        return 0
    print(f"{'ID':<4}{'名称':<16}{'状态':<12}{'登录方式':<10}{'网卡':<16}门户地址")
    for acc in accounts:
        print(
            f"{acc.id:<4}{acc.name:<16}{acc.last_state:<12}{acc.login_mode:<10}"
            f"{(acc.interface or '-'):<16}{acc.portal_url}"
        )
    return 0


def _print_bind(account: Account, info: dict[str, str]) -> None:
    if not info["interface"]:
        print(f"账号 #{account.id} {account.name}：网卡 (默认路由)")
        return
    if info["error"]:
        print(
            f"账号 #{account.id} {account.name}：网卡 {info['interface']} "
            f"-> 解析失败（{info['error']}）"
        )
        return
    print(
        f"账号 #{account.id} {account.name}：网卡 {info['interface']} "
        f"-> {info['ip']}（{info['detail']}）"
    )


def cmd_bind(args: argparse.Namespace) -> int:
    """给账号绑定 / 解绑网卡，或列出全部账号的绑定与当前解析结果。"""
    stdout_ready()
    from .. import bind as bind_mod

    store = Store()
    accounts = store.list_accounts()
    if not accounts:
        print("还没有账号，先用 `campusnet add` 添加。")
        return 2

    if not args.account:
        if args.clear or args.interface is not None:
            print("指定账号 ID 才能修改绑定；不带 ID 时只列出。", file=sys.stderr)
            return 2
        print(f"{'ID':<4}{'名称':<16}{'绑定网卡':<18}{'当前地址':<16}说明")
        for acc in accounts:
            info = bind_mod.describe(acc.interface)
            note = info["error"] or info["detail"]
            print(
                f"{acc.id:<4}{acc.name:<16}{(acc.interface or '(默认路由)'):<18}"
                f"{(info['ip'] or '-'):<16}{note}"
            )
        return 0

    # 审查 cli-api-11：--account/位置参数可能是超过 2^63-1 的大整数，
    # 直接 get_account 会让 sqlite3 抛 OverflowError，先按统一边界拦住。
    account_id_err = account_id_error(args.account)
    if account_id_err:
        print(f"campusnet bind: error: {account_id_err}", file=sys.stderr)
        return 2
    account = store.get_account(args.account)
    if account is None:
        print(f"账号 #{args.account} 不存在", file=sys.stderr)
        return 2

    if args.clear:
        target: str | None = ""
    elif args.interface is None:
        target = None
    else:
        target = args.interface.strip()
        if not target:
            print("网卡名不能为空；要恢复默认路由请用 --clear。", file=sys.stderr)
            return 2

    if target is None:
        _print_bind(account, bind_mod.describe(account.interface))
        return 0

    interface_err = _interface_error(target)
    if interface_err:
        # 审查 cli-api-12：不能绕过 validate_account 写入 API 会拒绝的脏网卡名。
        print(f"campusnet bind: error: {interface_err}", file=sys.stderr)
        return 2

    account.interface = target
    store.update_account(account.id, account)
    info = bind_mod.describe(target)
    store.add_event(
        f"账号 {account.name} 网卡绑定 -> {target or '(默认路由)'}",
        level="info",
        stage="account",
        account_id=account.id,
    )
    _print_bind(account, info)
    if target and info["error"]:
        print("提示：当前解析不到地址，网卡恢复后监控会自动生效；网卡名可用 `campusnet bind` 核对。")
    return 0


def cmd_token(_: argparse.Namespace) -> int:
    """打印局域网控制台令牌，不把令牌放进 URL 或数据库。"""
    stdout_ready()
    from ..auth import ApiAuth

    # 审查 cli-api-3：令牌文件过短/不可读时 ApiAuth 抛 RuntimeError，
    # 以前直出 traceback；按「一行错误 + 退出码 1」口径处理。
    try:
        token = ApiAuth().token
    except RuntimeError as exc:
        print(f"读不到 API 令牌：{exc}", file=sys.stderr)
        return 1
    print(token)
    return 0


def _plausible_passphrase_text(text: str) -> bool:
    """这段文本像不像人口令？（审查 cli-api-11）

    只用来给「无 BOM 的 UTF-16」当验证条件：GBK 或 UTF-8 的中文误按 UTF-16
    解码时，会落到韩文音节 / 私用区 / 彝文这类几乎不可能出现在口令里的区段。
    允许：ASCII 可打印、常见空白、Latin-1 可打印、CJK 基本区、中文标点、
    全角字符与常用标点；其余一律算不像。
    """
    if not text:
        return False
    for ch in text:
        code = ord(ch)
        if 0x20 <= code <= 0x7E or ch in "\r\n\t":
            continue
        if 0xA0 <= code <= 0xFF:
            continue
        if 0x4E00 <= code <= 0x9FFF:  # CJK 基本区
            continue
        if 0x3000 <= code <= 0x303F or 0x2000 <= code <= 0x206F:  # 中英文标点
            continue
        if 0xFF00 <= code <= 0xFFEF:  # 全角 / 半角形式
            continue
        return False
    return True


def _printable_passphrase_text(text: str) -> bool:
    """这段文本是否全是可打印 Unicode？（审查 cli-api-1）

    用于「严格 UTF-8 解码成功且含多字节字符」的场合：白名单只放行
    ASCII/Latin-1/CJK，会把合法的 emoji / 假名 / 谚文 / 西里尔口令判成
    『不像』，再落到无 NUL 的 UTF-16 猜测解成乱码。合法 UTF-8 文本只要每个
    字符可打印（或常见空白）就直接采用，不再受白名单限制。
    """
    if not text:
        return False
    return all(ch.isprintable() or ch in "\r\n\t" for ch in text)


def _utf16_candidates(raw: bytes) -> list[str]:
    """无 BOM 时按 NUL 的奇偶分布猜 UTF-16 字节序（审查 cli-api-11）。

    UTF-16LE 里 ASCII 字符的 0x00 在奇数位，BE 在偶数位；没有 NUL（整段都是
    中文）时两侧都试，交给可打印性校验挑。嗅探只给候选顺序，不再固定先 LE：
    以前 `'pw'.encode('utf-16-be')` 会被按 LE 解成「瀀眀」。
    """
    if len(raw) < 2 or len(raw) % 2 != 0:
        return []
    odd_nuls = raw[1::2].count(0)
    even_nuls = raw[0::2].count(0)
    if odd_nuls > even_nuls:
        return ["utf-16-le"]
    if even_nuls > odd_nuls:
        return ["utf-16-be"]
    return ["utf-16-le", "utf-16-be"]


def _decode_passphrase_bytes(raw: bytes) -> str:
    """口令文件字节 → 文本（审查 cli-api-1 / cli-api-11）。

    Windows 记事本/PowerShell 写出的口令文件编码很杂：UTF-8 可能带 BOM，
    PowerShell 5.1 的 Out-File / 重定向默认写 UTF-16LE(BOM)，中文记事本常见 GBK，
    也有无 BOM 的 UTF-16（部分编辑器/工具写出）。
    顺序：带 BOM 的 UTF-16 → UTF-8 BOM → 无 NUL 时先试严格 UTF-8
    → 无 BOM UTF-16（NUL 奇偶分布定字节序 + 可打印性校验）
    → UTF-8 / GB18030 / latin-1（charset.decode_bytes）。
    有 NUL 但两侧都不像 UTF-16 时明确报编码错误，不再静默落到 GB18030 乱码。
    """
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            pass
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            return raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            pass
    has_nul = b"\x00" in raw
    if not has_nul:
        # 纯 UTF-8（含中文 / emoji / 假名等）先认领：真 UTF-16 的中文很少恰好是
        # 合法 UTF-8。审查 cli-api-1：含多字节字符的合法 UTF-8 直接采用（只查
        # 可打印性），不能再被窄白名单否掉后落到无 NUL 的 UTF-16 猜测解成乱码。
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = ""
        if text:
            if not text.isascii():
                if _printable_passphrase_text(text):
                    return text
            elif _plausible_passphrase_text(text):
                return text
    for name in _utf16_candidates(raw):
        try:
            text = raw.decode(name)
        except UnicodeDecodeError:
            continue
        if _plausible_passphrase_text(text):
            return text
    if has_nul:
        raise UnicodeDecodeError(
            "utf-16",
            raw,
            0,
            len(raw),
            "无 BOM 的 UTF-16 口令文件无法确定字节序，请另存为 UTF-8 或带 BOM 的 UTF-16",
        )
    from ..charset import decode_bytes

    return decode_bytes(raw)


def _read_passphrase(path: str, prompt: str, *, confirm: bool = False) -> str:
    """取口令：优先从文件读（脚本/无人值守用），否则交互输入。"""
    from pathlib import Path

    if path:
        try:
            raw = Path(path).read_bytes()
        except OSError as exc:
            print(f"读不到口令文件 {path}：{exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        try:
            # 审查 cli-api-3：只去掉文件末尾的换行（编辑器/echo 自动加的），
            # 不能 .strip()——交互 getpass 分支原样使用输入，带首尾空格的口令
            # 在文件与终端两条路径会被归一化成不同值，导出/导入互不兼容。
            value = _decode_passphrase_bytes(raw).rstrip("\r\n")
        except UnicodeDecodeError as exc:
            # decode_bytes 兜底 latin-1 理论上不会抛；仍按「编码不支持」给可读错误。
            print(f"口令文件 {path} 的编码不支持：{exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        if not value:
            print(f"口令文件 {path} 是空的。", file=sys.stderr)
            raise SystemExit(2)
        return value

    from getpass import getpass

    # 审查 cli-api-1：计划任务、重定向 stdin、无控制台宿主下 getpass 抛
    # EOFError，Ctrl+C 抛 KeyboardInterrupt——与 menu.py / cli/system.py
    # 同口径：读不到口令按取消算，打印一行说明并退出 2，不甩 traceback。
    try:
        first = getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        print("\n未读到口令，已取消。", file=sys.stderr)
        raise SystemExit(2) from None
    if not first:
        print("口令不能为空，已取消。", file=sys.stderr)
        raise SystemExit(2)
    if confirm:
        try:
            second = getpass("再输一次确认：")
        except (EOFError, KeyboardInterrupt):
            print("\n未读到确认口令，已取消。", file=sys.stderr)
            raise SystemExit(2) from None
        if second != first:
            print("两次输入不一致，已取消。", file=sys.stderr)
            raise SystemExit(2)
    return first


def _cred_export_target(raw: str) -> Path:
    """--out 路径规范化（审查 cli-api-2）。

    --out '.' / '' / 已有目录时 Path.with_name() 会抛 ValueError（空 name），
    以前直出 traceback；统一把文件落到该目录下的默认文件名。
    """
    target = Path(str(raw)).expanduser()
    if not target.name or target.name in (".", "..") or target.is_dir():
        target = target / "campusnet-credentials.json"
    return target


def cmd_cred(args: argparse.Namespace) -> int:
    """导出/导入账号凭据，用于换机或重装系统。"""
    stdout_ready()
    from .. import credentials as cred_mod

    if args.cred_action == "export":
        store = Store()
        accounts = store.list_accounts()
        if not accounts:
            print("还没有账号，没什么可导出的。")
            return 2
        target = _cred_export_target(args.out)
        if target.exists() and not args.force:
            print(f"{target} 已存在；确认覆盖请加 --force。", file=sys.stderr)
            return 2
        passphrase = _read_passphrase(
            args.passphrase_file, "设置导出密码（迁移时要用它导入）：", confirm=True
        )
        try:
            envelope = cred_mod.export_accounts(store, passphrase)
            cred_mod.write_export(envelope, target)
        except (cred_mod.ExportError, OSError, ValueError) as exc:
            print(f"导出失败：{exc}", file=sys.stderr)
            return 2
        print(f"已导出 {len(accounts)} 个账号到 {target}")
        print("提示：该文件等价于明文口令，迁移完请删除或妥善保管。")
        return 0

    source = Path(args.file)
    try:
        envelope = cred_mod.read_export(source)
    except cred_mod.ExportError as exc:
        print(f"导入失败：{exc}", file=sys.stderr)
        return 2
    passphrase = _read_passphrase(args.passphrase_file, "输入导出时设置的口令：")
    # 审查 review9 storage-config-2：先解密校验口令/明文，再决定要不要打开数据库。
    # 旧实现 import_accounts(Store(), ...) 先构造 Store（mkdir + init_db，旧库还会
    # 迁移），--dry-run 和错误口令都会在磁盘上建库 / 改 user_version，与 help
    # 「只报告会做什么，不写数据库」相反。
    try:
        records = cred_mod.decrypt_export(envelope, passphrase)
        if args.dry_run:
            # --dry-run 全程只读：库不存在 → 空映射比较（不建库）；库存在 → 只读
            # 查询 accounts 表（不迁移、不改 user_version、不切 WAL）。
            existing = cred_mod.existing_accounts(db_path())
            report = cred_mod.import_records(
                None, records, dry_run=True, existing=existing
            )
        else:
            report = cred_mod.import_records(Store(), records)
    except (cred_mod.ExportError, OSError, OverflowError) as exc:
        # 审查 security-core-6：导出里 max_retries 为 Infinity 时 int(inf) 抛
        # OverflowError（credentials 内部漏接），不能让 CLI 甩 traceback。
        print(f"导入失败：{exc}", file=sys.stderr)
        return 2
    print(report.summary())
    return 0


def cmd_setup(args: argparse.Namespace) -> int:
    """一键配置：检查环境、生成快捷方式、自检，并告诉你下一步。"""
    stdout_ready()
    from ..setup_flow import run_setup

    report = run_setup(
        with_browser=args.with_browser, make_shortcuts=not args.no_shortcut
    )
    print(report.render())
    return 0 if report.ok else 1
