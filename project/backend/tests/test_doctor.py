"""doctor 自检：默认只查本地状态；探活用例单独打桩，不联网。"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
from campusnet import cli as cli_mod
from campusnet import doctor as doctor_mod


def _by_name(checks: list[doctor_mod.Check]) -> dict[str, doctor_mod.Check]:
    return {item.name: item for item in checks}


def test_doctor_without_accounts_warns(store) -> None:  # noqa: ANN001
    checks = doctor_mod.run(probe=False)
    account_check = _by_name(checks)["账号"]

    assert account_check.status == doctor_mod.WARN
    assert "还没有账号" in account_check.detail
    assert doctor_mod.exit_code(checks) == 0


def test_doctor_detects_live_lock_holder(store, tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """有别的进程真的持着锁时，doctor 要报 WARN 并说出持有者 PID。

    判定以内核文件锁为准：光写一个 PID 文件不算「持有」（PID 会被系统复用，
    那种判法会把服务永久挡在门外），所以这里必须让子进程真的去 acquire。
    """
    import textwrap
    from pathlib import Path

    backend = Path(__file__).resolve().parents[1]  # project/backend，campusnet 可导入
    lock_path = tmp_path / "held.lock"
    helper_code = textwrap.dedent(
        """
        import os, sys, time
        sys.path.insert(0, sys.argv[1])
        from campusnet.lockfile import SingleInstance
        lock = SingleInstance(sys.argv[2])
        print('ACQUIRED' if lock.acquire() else 'BLOCKED', flush=True)
        print(os.getpid(), flush=True)
        time.sleep(30)
        """
    )
    helper = subprocess.Popen(
        [sys.executable, "-c", helper_code, str(backend), str(lock_path)],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert helper.stdout.readline().strip() == "ACQUIRED"
        # 用子进程自报的 PID，不用 helper.pid：Windows 上 venv 的 python.exe 是个启动器，
        # 真正跑解释器的是它拉起的子进程，Popen.pid 与锁文件里记的那个根本不是一个数。
        # 原先断言 helper.pid 等于在赌「两者必相等」，这个前提在 venv 里不成立。
        holder_pid = helper.stdout.readline().strip()
        monkeypatch.setenv("CAMPUSNET_INSTANCE_LOCK_FILE", str(lock_path))

        check = _by_name(doctor_mod.run(probe=False))["实例锁"]

        assert check.status == doctor_mod.WARN
        assert holder_pid in check.detail
    finally:
        helper.terminate()
        helper.wait(timeout=10)


def test_doctor_reports_unwritable_database_dir(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    blocker = tmp_path / "blocked"
    blocker.write_text("not a dir", encoding="utf-8")
    monkeypatch.setenv("CAMPUSNET_DB", str(blocker / "x.db"))

    checks = doctor_mod.run(probe=False)

    assert _by_name(checks)["数据库"].status == doctor_mod.FAIL
    assert doctor_mod.exit_code(checks) == 1


def test_root_check_creates_missing_data_dir(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """审查 ops-platform-5：冻结版首次运行时数据目录还不存在，要先建再写探针。"""
    target = tmp_path / "fresh-home" / "campusnet"
    monkeypatch.setattr(doctor_mod, "ROOT", target)
    monkeypatch.setattr(doctor_mod.sys, "frozen", True, raising=False)

    check = doctor_mod._root_check()

    assert check.status == doctor_mod.OK
    assert check.name == "数据目录"
    assert target.is_dir()
    assert not (target / ".campusnet-doctor.tmp").exists()


def test_root_check_fails_when_root_is_a_file(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    blocker = tmp_path / "blocked"
    blocker.write_text("not a dir", encoding="utf-8")
    monkeypatch.setattr(doctor_mod, "ROOT", blocker)

    check = doctor_mod._root_check()

    assert check.status == doctor_mod.FAIL
    assert "不可写" in check.detail


def test_setup_first_run_with_missing_root_does_not_fail(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """首次 setup 的 doctor 第 4 步不应因数据目录尚不存在而报 FAIL。"""
    target = tmp_path / "brand-new" / "data"
    monkeypatch.setattr(doctor_mod, "ROOT", target)

    checks = doctor_mod.run(probe=False)

    assert _by_name(checks)["仓库目录"].status == doctor_mod.OK
    assert doctor_mod.exit_code(checks) == 0


def test_doctor_probe_uses_account_targets(store, account, monkeypatch) -> None:  # noqa: ANN001
    """探活项要覆盖多目标配置：第一个被拦、第二个放行即算在线。"""
    account.probe_url = "http://127.0.0.1:1/blocked http://127.0.0.1:2/ok"
    store.add_account(account)
    seen: list[str] = []

    def fake_probe(url: str, timeout: float = 4.0, insecure: bool = False):
        seen.append(url)
        online = url.endswith("/ok")
        return doctor_mod.probe_mod.ProbeResult(
            online, "online" if online else "unreachable", "", url
        )

    monkeypatch.setattr(doctor_mod.probe_mod, "probe", fake_probe)
    checks = doctor_mod.run(probe=True)

    probe_checks = [item for item in checks if item.name.startswith("探活 ")]
    assert probe_checks and probe_checks[0].status == doctor_mod.OK
    assert seen == ["http://127.0.0.1:1/blocked", "http://127.0.0.1:2/ok"]


def test_doctor_json_is_machine_readable(store) -> None:  # noqa: ANN001
    payload = json.loads(doctor_mod.render(doctor_mod.run(probe=False), as_json=True))

    assert any(item["name"] == "运行环境" for item in payload)
    assert all(set(item) == {"name", "status", "detail"} for item in payload)


def test_doctor_reports_notify_configuration(store) -> None:  # noqa: ANN001
    assert _by_name(doctor_mod.run(probe=False))["失败通知"].status == doctor_mod.WARN

    store.set_setting("notify_url", "http://hook.test/x")

    assert _by_name(doctor_mod.run(probe=False))["失败通知"].status == doctor_mod.OK


def test_render_lists_failed_checks_at_the_end() -> None:
    """满屏几十行里 FAIL 容易被划过去，末尾必须再点名一次。"""
    checks = [
        doctor_mod.Check("运行环境", doctor_mod.OK, "Python 3.12"),
        doctor_mod.Check("服务端口", doctor_mod.FAIL, "2268 被占用"),
        doctor_mod.Check("失败通知", doctor_mod.WARN, "未配置"),
        doctor_mod.Check("数据目录", doctor_mod.FAIL, "不可写"),
    ]

    text = doctor_mod.render(checks)

    assert text.rstrip().endswith("需要先处理这 2 项：服务端口、数据目录")
    # 检查顺序是刻意排的，渲染不该重排。
    assert text.index("运行环境") < text.index("服务端口") < text.index("数据目录")


def test_render_stays_quiet_when_nothing_failed() -> None:
    checks = [
        doctor_mod.Check("运行环境", doctor_mod.OK, "Python 3.12"),
        doctor_mod.Check("失败通知", doctor_mod.WARN, "未配置"),
    ]

    text = doctor_mod.render(checks)

    assert "需要先处理" not in text
    assert text.count("\n") == len(checks) - 1


def test_render_json_has_no_summary_line() -> None:
    """摘要只属于人看的文本；机器读的 JSON 保持 [{name,status,detail}]。"""
    checks = [doctor_mod.Check("服务端口", doctor_mod.FAIL, "占用")]

    payload = json.loads(doctor_mod.render(checks, as_json=True))

    assert payload == [{"name": "服务端口", "status": "fail", "detail": "占用"}]


def test_compare_versions_handles_prefixes() -> None:
    assert doctor_mod.compare_versions("1.1.0", "v1.1.0") == "same"
    assert doctor_mod.compare_versions("1.1.0", "1.2.0") == "older"
    assert doctor_mod.compare_versions("1.2.0", "1.1.9") == "newer"
    assert doctor_mod.compare_versions("1.1", "1.1.0") == "same"


def test_update_check_skips_network_when_disabled() -> None:
    check = doctor_mod._update_check(enabled=False)

    assert check.status == doctor_mod.OK
    assert "未联网" in check.detail


def test_update_check_reports_newer_release(monkeypatch) -> None:  # noqa: ANN001
    class FakeResponse:
        def read(self) -> bytes:
            return '{"tag_name": "v9.9.9"}'.encode("utf-8")

        def __enter__(self) -> "FakeResponse":
            return self

        def __exit__(self, *_exc: object) -> bool:
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: FakeResponse())

    check = doctor_mod._update_check()

    assert check.status == doctor_mod.WARN
    assert "9.9.9" in check.detail


def test_update_check_survives_network_error(monkeypatch) -> None:  # noqa: ANN001
    def boom(*_a: object, **_k: object) -> None:
        raise OSError("no network")

    monkeypatch.setattr("urllib.request.urlopen", boom)

    check = doctor_mod._update_check()

    assert check.status == doctor_mod.OK
    assert "已忽略" in check.detail


def test_doctor_fails_when_bootstart_would_not_apply(store, monkeypatch) -> None:  # noqa: ANN001
    """「装了但不会生效」必须报 FAIL：这正是用户重启后才发现没网的场景。"""
    from pathlib import Path

    from campusnet import bootstart as boot_mod

    monkeypatch.setattr(
        boot_mod,
        "status",
        lambda: boot_mod.BootStatus(
            True,
            True,
            Path("/tmp/campusnet.desktop"),
            "已写入 XDG autostart，但当前环境没有桌面会话，登录时不会被执行",
            True,
            effective=False,
        ),
    )

    checks = doctor_mod.run(probe=False)

    assert _by_name(checks)["开机自启动"].status == doctor_mod.FAIL
    assert doctor_mod.exit_code(checks) == 1


def test_cli_doctor_prints_report(store, capsys) -> None:  # noqa: ANN001
    assert cli_mod.main(["doctor", "--no-probe"]) == 0

    out = capsys.readouterr().out
    assert "运行环境" in out
    assert "开机自启动" in out


TUN_ROUTE_TABLE = """
IPv4 Route Table
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0       10.128.0.1   10.128.243.183     25
          0.0.0.0          0.0.0.0       198.18.0.2       198.18.0.1      0
"""

CLEAN_ROUTE_TABLE = """
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0       10.128.0.1   10.128.243.183     25
"""


def test_tun_check_warns_on_fake_ip_gateway(monkeypatch) -> None:  # noqa: ANN001
    from campusnet import netmatch as netmatch_mod

    monkeypatch.setattr(netmatch_mod, "_run", lambda args, timeout=5.0: TUN_ROUTE_TABLE)
    check = doctor_mod._tun_check("nt")
    assert check.status == doctor_mod.WARN
    assert "198.18.0.2" in check.detail and "DIRECT" in check.detail


def test_tun_check_clean_and_empty(monkeypatch) -> None:  # noqa: ANN001
    from campusnet import netmatch as netmatch_mod

    monkeypatch.setattr(netmatch_mod, "_run", lambda args, timeout=5.0: CLEAN_ROUTE_TABLE)
    check = doctor_mod._tun_check("nt")
    assert check.status == doctor_mod.OK and "10.128.0.1" in check.detail
    monkeypatch.setattr(netmatch_mod, "_run", lambda args, timeout=5.0: "")
    assert doctor_mod._tun_check("nt").status == doctor_mod.OK
    assert doctor_mod._tun_check("posix").status == doctor_mod.OK


def test_tun_check_posix_detects_fake(monkeypatch) -> None:  # noqa: ANN001
    from campusnet import netmatch as netmatch_mod

    monkeypatch.setattr(
        netmatch_mod,
        "_run",
        lambda args, timeout=5.0: "default via 198.18.0.2 dev utun5 proto static\n",
    )
    check = doctor_mod._tun_check("posix")
    assert check.status == doctor_mod.WARN and "198.18.0.2" in check.detail


def test_doctor_run_includes_tun_check(store) -> None:  # noqa: ANN001
    names = {item.name for item in doctor_mod.run(probe=False)}
    assert "代理/TUN 干扰" in names


# ---------- 审查 P3-89：数据库检查不再就地迁移旧库 ----------


def test_read_schema_version_handles_missing_and_corrupt(tmp_path) -> None:  # noqa: ANN001
    assert doctor_mod._read_schema_version(tmp_path / "nope.db") is None
    bad = tmp_path / "bad.db"
    bad.write_text("not a sqlite database", encoding="utf-8")
    assert doctor_mod._read_schema_version(bad) is None


def test_doctor_storage_check_warns_without_migrating_old_db(
    tmp_path, monkeypatch  # noqa: ANN001
) -> None:
    """旧结构库只提示「下次启动会迁移」，自检本身不得改 user_version。"""
    import sqlite3

    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA user_version = 3")
    conn.close()
    monkeypatch.setenv("CAMPUSNET_DB", str(db))

    check, store = doctor_mod._storage_check()

    assert check.status == doctor_mod.WARN
    assert "下次启动会执行迁移" in check.detail
    assert store is None
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
    finally:
        conn.close()


def test_doctor_storage_check_current_db_reports_ok(tmp_db) -> None:  # noqa: ANN001
    from campusnet.storage import SCHEMA_VERSION, Store

    Store(tmp_db)
    check, store = doctor_mod._storage_check()

    assert check.status == doctor_mod.OK
    assert f"{SCHEMA_VERSION}/{SCHEMA_VERSION}" in check.detail
    assert store is not None


def test_doctor_run_with_old_db_stays_warn_only(
    tmp_path, monkeypatch  # noqa: ANN001
) -> None:
    import sqlite3

    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA user_version = 1")
    conn.close()
    monkeypatch.setenv("CAMPUSNET_DB", str(db))

    checks = doctor_mod.run(probe=False)

    assert _by_name(checks)["数据库"].status == doctor_mod.WARN
    # 旧库未迁移：user_version 保持原样
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
    finally:
        conn.close()


def test_keyfile_check_reports_env_and_missing(monkeypatch, tmp_path) -> None:  # noqa: ANN001
    """security-core-7：加密密钥来自环境变量 / 尚未生成时都报 OK。"""
    monkeypatch.setenv("CAMPUSNET_OBF_KEY", "x" * 32)
    assert doctor_mod._keyfile_check().status == doctor_mod.OK
    monkeypatch.delenv("CAMPUSNET_OBF_KEY", raising=False)
    monkeypatch.setenv("CAMPUSNET_KEY_FILE", str(tmp_path / "nokey"))
    chk = doctor_mod._keyfile_check()
    assert chk.status == doctor_mod.OK and "尚未生成" in chk.detail


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_keyfile_check_warns_on_loose_permissions(monkeypatch, tmp_path) -> None:  # noqa: ANN001
    """security-core-7：POSIX 上密钥文件权限过宽报 WARN，0600 报 OK。"""
    monkeypatch.delenv("CAMPUSNET_OBF_KEY", raising=False)
    key = tmp_path / "k.key"
    key.write_text("x", encoding="utf-8")
    key.chmod(0o644)
    monkeypatch.setenv("CAMPUSNET_KEY_FILE", str(key))
    chk = doctor_mod._keyfile_check()
    assert chk.status == doctor_mod.WARN and "0o600" in chk.detail
    key.chmod(0o600)
    assert doctor_mod._keyfile_check().status == doctor_mod.OK


# ------ review5 storage-config-11 ------


def test_doctor_storage_check_reports_corrupt_db_with_wal_hint(
    tmp_path, monkeypatch  # noqa: ANN001
) -> None:
    """storage-config-11：坏库由 PRAGMA quick_check 报 FAIL，并提示保留 -wal/-shm。"""
    from campusnet import storage as storage_mod

    db = tmp_path / "bad.db"
    db.write_bytes(b"this is not a sqlite database at all")
    monkeypatch.setenv("CAMPUSNET_DB", str(db))

    check, store = doctor_mod._storage_check()

    assert check.status == doctor_mod.FAIL and store is None
    assert "完整性检查失败" in check.detail
    assert "-wal" in check.detail and "-shm" in check.detail
    ok, _detail = storage_mod.integrity_check(db)
    assert ok is False


def test_integrity_check_accepts_missing_and_good_db(tmp_path) -> None:  # noqa: ANN001
    from campusnet import storage as storage_mod

    assert storage_mod.integrity_check(tmp_path / "missing.db")[0] is True
    db = tmp_path / "ok.db"
    storage_mod.Store(db)
    assert storage_mod.integrity_check(db)[0] is True


# ---------- review12：NCSI 主动探测与关键网络服务检查 ----------


def test_ncsi_check_warns_when_active_probing_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor_mod, "_read_ncsi_settings", lambda: {"EnableActiveProbing": 0})
    check = doctor_mod._ncsi_check("nt")
    assert check.status == doctor_mod.WARN and "EnableActiveProbing" in check.detail

    # 策略键关掉主动探测同样算关闭
    monkeypatch.setattr(doctor_mod, "_read_ncsi_settings", lambda: {
        "EnableActiveProbing": 1, "PolicyEnableActiveProbing": 0,
        "ActiveWebProbeHost": "www.msftconnecttest.com",
    })
    assert doctor_mod._ncsi_check("nt").status == doctor_mod.WARN


def test_ncsi_check_warns_when_probe_host_modified(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor_mod, "_read_ncsi_settings", lambda: {
        "EnableActiveProbing": 1, "ActiveWebProbeHost": "www.example.com", "ActiveWebProbePath": "connecttest.txt",
    })
    check = doctor_mod._ncsi_check("nt")
    assert check.status == doctor_mod.WARN and "www.example.com" in check.detail


def test_ncsi_check_ok_and_non_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor_mod, "_read_ncsi_settings", lambda: {
        "EnableActiveProbing": 1, "ActiveWebProbeHost": "www.msftconnecttest.com", "ActiveWebProbePath": "connecttest.txt",
    })
    check = doctor_mod._ncsi_check("nt")
    assert check.status == doctor_mod.OK and "www.msftconnecttest.com" in check.detail

    check = doctor_mod._ncsi_check("posix")
    assert check.status == doctor_mod.OK and "非 Windows" in check.detail

    monkeypatch.setattr(doctor_mod, "_read_ncsi_settings", lambda: {})
    assert doctor_mod._ncsi_check("nt").status == doctor_mod.OK


def test_net_services_check_reports_disabled_and_fix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor_mod, "_read_network_service_starts", lambda: {
        "WlanSvc": 4, "RmSvc": 3, "NlaSvc": 3, "Dhcp": 2, "Dnscache": 2,
    })
    check = doctor_mod._net_services_check("nt")
    assert check.status == doctor_mod.WARN
    assert "WlanSvc" in check.detail and "sc config WlanSvc start= demand" in check.detail

    # Dhcp 被禁用时恢复命令是 auto
    monkeypatch.setattr(doctor_mod, "_read_network_service_starts", lambda: {"Dhcp": 4})
    check = doctor_mod._net_services_check("nt")
    assert check.status == doctor_mod.WARN and "sc config Dhcp start= auto" in check.detail

    monkeypatch.setattr(doctor_mod, "_read_network_service_starts", lambda: {
        "WlanSvc": 2, "RmSvc": 3, "NlaSvc": 3, "Dhcp": 2, "Dnscache": 2,
    })
    assert doctor_mod._net_services_check("nt").status == doctor_mod.OK
    assert doctor_mod._net_services_check("posix").status == doctor_mod.OK


def test_doctor_run_includes_ncsi_and_net_services_checks(store) -> None:  # noqa: ANN001
    names = {item.name for item in doctor_mod.run(probe=False)}
    assert "系统联网探测 (NCSI)" in names and "关键网络服务" in names


# ---------- review12：网卡 IPv4 / APIPA 检查 ----------


def test_ipv4_check_warns_on_apipa(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import access as access_mod

    monkeypatch.setattr(
        access_mod, "local_ipv4_addresses",
        lambda: [("以太网", "169.254.10.20"), ("WLAN", "10.0.0.5")],
    )
    check = doctor_mod._ipv4_addresses_check()
    assert check.status == doctor_mod.WARN
    assert "以太网" in check.detail and "169.254" in check.detail and "ipconfig /renew" in check.detail


def test_ipv4_check_ignores_virtual_and_wifi_direct_adapters(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import access as access_mod

    monkeypatch.setattr(
        access_mod, "local_ipv4_addresses",
        lambda: [
            ("以太网", "10.128.228.108"),
            ("WLAN", "10.110.47.159"),
            ("本地连接* 10", "169.254.243.104"),
            ("FlClash", "198.18.0.1"),
            ("Npcap Loopback Adapter", "169.254.222.228"),
            ("Loopback Pseudo-Interface 1", "127.0.0.1"),
        ],
    )
    check = doctor_mod._ipv4_addresses_check()
    assert check.status == doctor_mod.OK and "2 块" in check.detail

    monkeypatch.setattr(access_mod, "local_ipv4_addresses", lambda: [])
    assert doctor_mod._ipv4_addresses_check().status == doctor_mod.OK

    monkeypatch.setattr(access_mod, "local_ipv4_addresses", lambda: [("FlClash", "198.18.0.1")])
    check = doctor_mod._ipv4_addresses_check()
    assert check.status == doctor_mod.WARN and "没有可用" in check.detail


def test_doctor_run_includes_ipv4_check(store) -> None:  # noqa: ANN001
    names = {item.name for item in doctor_mod.run(probe=False)}
    assert "网卡 IPv4" in names
