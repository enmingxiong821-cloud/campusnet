#!/usr/bin/env python3
"""C4-01 探针：在临时库里离线复现「凭据被拒 → 冷却 → 跳过登录 → 冷却清除」。

不碰生产库、不发网络请求：探活结果、portal.login 与门户会话复核
（Monitor._portal_recheck / portal.session_state）都换成替身，并临时禁止创建
网络套接字（审查 P2-62）。被测的是产品自己的 Monitor 状态机，输出一行机器可判的结论：

    VERDICT terminal_retries=1 cooldown_written=yes cooldown_skip=yes cooldown_cleared=yes

断言的四件事（对应 C4-01 的通过判据）：
  1. terminal_retries=1：门户明确拒绝凭据时，一轮内只提交 1 次（max_retries=3 也不再灌）
  2. cooldown_written=yes：冷却写入，并在事件日志留下 stage=login 的冷却事件
  3. cooldown_skip=yes：冷却期内下一轮跳过登录（login 调用次数不增、attempts=0）
  4. cooldown_cleared=yes：冷却被清掉后登录成功，冷却自动清除

用法: python cooldown_probe.py --backend <repo>/project/backend
"""

from __future__ import annotations

import argparse
import os
import socket
import sys
import tempfile
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="C4-01 冷却/重试上限离线探针")
    ap.add_argument("--backend", required=True, help="campusnet 包所在的后端目录")
    args = ap.parse_args(argv)

    backend = Path(args.backend).resolve()
    if not (backend / "campusnet").is_dir():
        print(f"ERROR 找不到 campusnet 包：{backend}")
        return 2
    sys.path.insert(0, str(backend))

    with tempfile.TemporaryDirectory(prefix="audit-cooldown-") as tmp:
        os.environ["CAMPUSNET_LOG_DIR"] = str(Path(tmp) / "logs")

        from campusnet import monitor as monitor_mod
        from campusnet.monitor import Monitor
        from campusnet.portal import LoginResult
        from campusnet.storage import STATE_LOGGED_IN, Account, Store

        state = {"online": False, "mode": "terminal"}
        calls = {"login": 0}

        def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
            return monitor_mod.probe_mod.ProbeResult(
                state["online"],
                "online" if state["online"] else "redirected",
                "stub",
                url,
            )

        def fake_login(*_a, **_k):
            calls["login"] += 1
            if state["mode"] == "terminal":
                return LoginResult("failed", "密码错误", terminal=True)
            state["online"] = True  # 登录成功后复检探活放行
            return LoginResult("success", "登录成功")

        def fake_recheck(*_a, **_k):
            return None, "stub"

        monitor_mod.probe_mod.probe = fake_probe
        monitor_mod.portal.login = fake_login
        # 审查 P2-62：非 SRUN 的 _portal_recheck 会走 portal.session_state 发真实
        # HTTP 请求；会话复核两处都换成替身，且整轮禁止创建网络套接字。
        Monitor._portal_recheck = fake_recheck
        monitor_mod.portal.session_state = fake_recheck

        store = Store(Path(tmp) / "probe.db")
        acc_id = store.add_account(
            Account(
                name="probe",
                portal_url="http://10.0.0.1/eportal/portal/login",  # 非 SRUN：会话复核被替身短路，不走网络
                username="probe-user",
                password="probe-pw",
                login_mode="http",
                max_retries=3,
            )
        )
        mon = Monitor(store, interval=10)
        acc = store.get_account(acc_id)

        real_socket = socket.socket

        def forbid_socket(*_a, **_k):
            raise AssertionError("离线探针不得发起网络连接")

        socket.socket = forbid_socket
        try:
            first = mon.check_account(acc)
            login_calls_after_first = calls["login"]
            events = [str(e.get("message", "")) for e in store.list_events(limit=50)]
            cooldown_written = any("冷却" in m and "不再反复提交登录" in m for m in events)
            terminal_retries = first.attempts if login_calls_after_first == first.attempts else -1

            second = mon.check_account(acc)
            cooldown_skip = calls["login"] == login_calls_after_first and second.attempts == 0

            cleared_first = mon.clear_credential_cooldown(acc_id)
            state["mode"] = "success"
            third = mon.check_account(store.get_account(acc_id))
            cooldown_cleared = (
                cleared_first
                and third.state == STATE_LOGGED_IN
                and mon.clear_credential_cooldown(acc_id) is False
            )
        finally:
            socket.socket = real_socket

        yes = lambda b: "yes" if b else "no"  # noqa: E731
        print(f"first.state={first.state} first.attempts={first.attempts} login_calls={login_calls_after_first}")
        print(f"second.state={second.state} second.attempts={second.attempts} message={second.message}")
        print(f"third.state={third.state} cleared_first={cleared_first}")
        print(
            "VERDICT "
            f"terminal_retries={terminal_retries} "
            f"cooldown_written={yes(cooldown_written)} "
            f"cooldown_skip={yes(cooldown_skip)} "
            f"cooldown_cleared={yes(cooldown_cleared)}"
        )
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
