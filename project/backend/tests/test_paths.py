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
        env=env,
        cwd=str(BACKEND),
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines() == ["2268", "127.0.0.1"]
