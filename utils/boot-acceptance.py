"""开机验收：重启后不做任何人工操作，验证「来电 → 自启 → 认证 → 联网」整条链。

与 `bootstart verify` 的区别：那条只证明「启动项注册成功」，这条要证明
「系统已经自己连上网了」。四行判据全部通过才算验收通过：

    1. 启动项：已注册，且载体在本机真的会被执行（登录后 vs 无需登录要分清）
    2. 服务进程：单实例锁被别的进程持有，说明 serve 已经起来
    3. 网络：探活放行（canary 地址可达）
    4. 账号：所有启用账号的最近状态为 online / logged_in

用法（重启后等 30 秒再跑，或直接 --timeout 180 让它自动重试到通过）：

    python utils/boot-acceptance.py --timeout 180
    python utils/boot-acceptance.py --timeout 180 --json 验收证据.json
"""

# 审查 P3-88：原头部用法写了不存在的 --wait；实际只有 --timeout（0=只测一次）。
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1] / "project" / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from campusnet import bootstart as bootstart_mod  # noqa: E402
from campusnet import probe as probe_mod  # noqa: E402
from campusnet.lockfile import SingleInstance  # noqa: E402
from campusnet.paths import instance_lock_path  # noqa: E402
from campusnet.storage import Store  # noqa: E402

ONLINE_STATES = ("online", "logged_in")


def _is_no_login_carrier(st: object) -> bool:
    """载体是否是「无需登录」语义（计划任务 / 系统级单元 / LaunchDaemon）。

    审查 ops-platform-4：启动文件夹、XDG autostart、LaunchAgent 都要有人登录
    才会拉起；只看 installed/effective 会把「登录后自启」当「来电自启」验收通过。
    BootStatus.no_login 是首选判据；旧对象/桩没有该字段时再从 detail 兜底识别
    （真正的「无需登录」载体 detail 必带「无需登录」，登录后载体的说明里会带
    「登录后」或只是「XDG 登录自启动」，两者不会混淆）。
    """
    explicit = getattr(st, "no_login", None)
    if isinstance(explicit, bool):
        return explicit
    detail = str(getattr(st, "detail", ""))
    return "无需登录" in detail and "登录后" not in detail


def check_boot_entry() -> tuple[bool, str]:
    st = bootstart_mod.status()
    if not st.supported:
        return False, f"平台不支持：{st.detail}"
    if not st.installed:
        return False, "未安装开机启动项"
    if not st.effective:
        return False, f"已安装但本机不会执行：{st.detail}"
    if not _is_no_login_carrier(st):
        hint = bootstart_mod.unattended_hint()
        detail = f"只装了登录后自启，不满足「无需登录」：{st.detail}"
        if hint:
            detail += f"；{hint}"
        return False, detail
    return True, st.detail or f"已注册（{st.path or '计划任务'}）"


def check_service() -> tuple[bool, str]:
    lock = SingleInstance(instance_lock_path())
    if lock.is_held_by_other_process():
        pid = lock.holder_pid()
        return True, f"服务进程在运行（PID {pid}）" if pid else "服务进程在运行"
    return False, "单实例锁无人持有：serve 未启动"


def check_network(store: Store) -> tuple[bool, str]:
    accounts = store.list_accounts(enabled_only=True)
    url = accounts[0].probe_url if accounts else ""
    if not url:
        return False, "没有可用的探活地址"
    result = probe_mod.probe_configured(url)
    return result.online, f"{result.status} {result.detail}".strip()


def check_accounts(store: Store) -> tuple[bool, str]:
    accounts = store.list_accounts(enabled_only=True)
    if not accounts:
        return False, "没有启用中的账号"
    bad = [a for a in accounts if (a.last_state or "").lower() not in ONLINE_STATES]
    if bad:
        names = ", ".join(f"{a.name}={a.last_state}" for a in bad)
        return False, f"未就绪：{names}"
    return True, "、".join(f"{a.name}={a.last_state}" for a in accounts)


def snapshot(store: Store) -> list[dict[str, object]]:
    rows = []
    for name, fn in (
        ("启动项", lambda: check_boot_entry()),
        ("服务进程", lambda: check_service()),
        ("网络", lambda: check_network(store)),
        ("账号", lambda: check_accounts(store)),
    ):
        try:
            ok, detail = fn()
        except Exception as exc:  # noqa: BLE001 - 单项异常不能打断整张验收表
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        rows.append({"item": name, "ok": ok, "detail": detail})
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="开机后自动连接验收")
    parser.add_argument("--timeout", type=int, default=0, help="最多等待多少秒（0=只测一次）")
    parser.add_argument("--interval", type=int, default=10, help="等待期间的重测间隔")
    parser.add_argument("--json", default="", help="把证据写到指定 JSON 文件")
    args = parser.parse_args(argv)

    store = Store()
    deadline = time.monotonic() + max(0, args.timeout)
    rows: list[dict[str, object]] = []
    while True:
        rows = snapshot(store)
        if all(r["ok"] for r in rows):
            break
        if time.monotonic() >= deadline:
            break
        print(f"尚未就绪，{args.interval} 秒后重测（剩余 {int(deadline - time.monotonic())} 秒）")
        time.sleep(max(1, args.interval))

    passed = sum(1 for r in rows if r["ok"])
    for row in rows:
        mark = "PASS" if row["ok"] else "FAIL"
        print(f"[{mark}] {row['item']}: {row['detail']}")

    evidence = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "platform": bootstart_mod.platform_name(),
        "passed": passed,
        "total": len(rows),
        "rows": rows,
    }
    if args.json:
        Path(args.json).write_text(
            json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(f"证据已写入 {args.json}")

    print(f"结论：{passed}/{len(rows)} 通过")
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
