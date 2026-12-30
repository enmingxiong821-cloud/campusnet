"""paths.py 的端口环境变量解析：坏值不能拖垮 import。"""

from __future__ import annotations

import os
import subprocess
import sys
import warnings
from pathlib import Path

import pytest
from campusnet import paths

BACKEND = Path(__file__).resolve().parents[1]


def test_env_port_uses_default_when_unset_or_empty(monkeypatch) -> None:  # noqa: ANN001
    for raw in (None, "", "   "):
        if raw is None:
            monkeypatch.delenv("CAMPUSNET_PORT_TEST", raising=False)
        else:
            monkeypatch.setenv("CAMPUSNET_PORT_TEST", raw)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            assert paths._env_port("CAMPUSNET_PORT_TEST", 2268, (1, 65535)) == 2268
        assert caught == []


def test_env_port_strips_and_parses_valid_value(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setenv("CAMPUSNET_PORT_TEST", " 2345 ")
    assert paths._env_port("CAMPUSNET_PORT_TEST", 2268, (1, 65535)) == 2345


@pytest.mark.parametrize("raw", ["abc", "12.5", "0", "-1", "70000"])
def test_env_port_falls_back_and_warns_on_bad_value(monkeypatch, raw: str) -> None:  # noqa: ANN001
    monkeypatch.setenv("CAMPUSNET_PORT_TEST", raw)
    with pytest.warns(RuntimeWarning):
        assert paths._env_port("CAMPUSNET_PORT_TEST", 2268, (1, 65535)) == 2268


def test_unused_web_port_and_host_constants_are_gone() -> None:
    """审查 storage-config-6：全仓无引用的 WEB_PORT / WEB_HOST 已删除。"""
    assert not hasattr(paths, "WEB_PORT")
    assert not hasattr(paths, "WEB_HOST")


@pytest.mark.parametrize("raw", ["", "abc", "0", "70000"])
def test_import_does_not_crash_on_bad_api_port_env(raw: str) -> None:
    """审查 storage-config-6：CAMPUSNET_API_PORT 坏值只回退默认，不再 import 崩。"""
    env = os.environ.copy()
    env["CAMPUSNET_API_PORT"] = raw
    env["PYTHONPATH"] = str(BACKEND) + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-c",
            "import campusnet.paths as p; print(p.API_PORT); print(p.API_HOST)",
        ],
        capture_output=True,
        text=True,
        # 子进程会往 stderr 打中文 RuntimeWarning；CI 设了 PYTHONIOENCODING=utf-8，
        # 父进程不指定 encoding 时 Windows 默认按 GBK 解码 → _readerthread 抛
        # UnicodeDecodeError（tests-quality-4）。显式 UTF-8 + replace 与平台无关。
        encoding="utf-8",
        errors="replace",
        env=env,
        cwd=str(BACKEND),
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines() == ["2268", "127.0.0.1"]


def test_campusnet_home_only_applies_to_frozen_and_is_documented(monkeypatch, tmp_path) -> None:  # noqa: ANN001
    """storage-config-4：CAMPUSNET_HOME 只改冻结版的数据根目录，README 要如实说明。"""
    target = tmp_path / "custom-home"
    monkeypatch.setenv("CAMPUSNET_HOME", str(target))
    assert paths.data_home(tmp_path) == target
    resource, data = paths.resolve_roots(
        frozen=False, bundle=Path("/bundle"), source=Path("/repo")
    )
    assert (resource, data) == (Path("/repo"), Path("/repo")), "源码运行方式下 CAMPUSNET_HOME 不改变数据根"

    readme = (Path(__file__).resolve().parents[3] / "README.md").read_text(encoding="utf-8")
    home_rows = [line for line in readme.splitlines() if "`CAMPUSNET_HOME`" in line]
    assert home_rows, "README 环境变量表缺 CAMPUSNET_HOME 说明"
    assert any("仅冻结版" in row and "CAMPUSNET_DB" in row for row in home_rows), (
        "README 应说明 CAMPUSNET_HOME 仅冻结版生效、源码运行请用 CAMPUSNET_DB"
    )
