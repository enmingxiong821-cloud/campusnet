"""updater：Release 检查、平台资产选择、下载与 sha256 校验。"""

from __future__ import annotations

import hashlib
import json

import pytest

from campusnet import cli, updater

RELEASE = {
    "tag_name": "v9.9.9",
    "name": "校园网自连 v9.9.9",
    "html_url": "https://github.com/enmingxiong821-cloud/campusnet/releases/tag/v9.9.9",
    "published_at": "2026-12-27T00:00:00Z",
    "assets": [
        {"name": "campusnet-9.9.9-windows-x64.exe", "size": 10, "browser_download_url": "https://x/w.exe", "digest": "sha256:" + "a" * 64},
        {"name": "campusnet-9.9.9-linux-x64", "size": 20, "browser_download_url": "https://x/l", "digest": ""},
        {"name": "campusnet-9.9.9-linux-arm64", "size": 21, "browser_download_url": "https://x/la", "digest": ""},
        {"name": "campusnet-9.9.9-macos-arm64", "size": 22, "browser_download_url": "https://x/m", "digest": ""},
        {"name": "campusnet-9.9.9.apk", "size": 30, "browser_download_url": "https://x/a.apk", "digest": ""},
        {"name": "campusnet-9.9.9.zip", "size": 40, "browser_download_url": "https://x/z.zip", "digest": ""},
        {"name": "campusnet-9.9.9.zip.sha256", "size": 87, "browser_download_url": "https://x/z.sha256", "digest": ""},
    ],
}


class _Resp:
    def __init__(self, payload: bytes, status: int = 200) -> None:
        self._payload = payload
        self._offset = 0
        self.status = status
        self.headers = {"Content-Length": str(len(payload))}

    def read(self, n: int = -1) -> bytes:
        if n < 0:
            n = len(self._payload)
        chunk = self._payload[self._offset:self._offset + n]
        self._offset += len(chunk)
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *args):  # noqa: ANN002
        return False


def test_asset_platform_key_and_pick() -> None:
    names = {
        "campusnet-2.12.0-windows-x64.exe": "windows-x64",
        "campusnet-2.12.0-linux-x64": "linux-x64",
        "campusnet-2.12.0-linux-arm64": "linux-arm64",
        "campusnet-2.12.0-macos-arm64": "macos-arm64",
        "campusnet-2.12.0.apk": "apk",
        "campusnet-2.12.0.zip": "zip",
        "campusnet-2.12.0.zip.sha256": "sha256",
        "other.bin": "other",
    }
    for name, key in names.items():
        assert updater.asset_platform_key(name) == key
    summary = updater.summarize(RELEASE)
    assets = [item["raw"] for item in summary["assets"]]
    assert updater.pick_asset(assets, "linux-arm64")["name"].endswith("linux-arm64")
    assert updater.pick_asset(assets, "nope") is None
    assert updater.pick_by_name(assets, "zip.sha256")["name"].endswith(".zip.sha256")
    assert updater.pick_by_name(assets, "") is None
    assert summary["tag"] == "v9.9.9" and summary["assets"][0]["platform"] == "windows-x64"
    assert summary["assets"][0]["digest"] == "a" * 64


def test_platform_key() -> None:
    assert updater.platform_key("win32", "AMD64") == "windows-x64"
    assert updater.platform_key("darwin", "arm64") == "macos-arm64"
    assert updater.platform_key("linux", "x86_64") == "linux-x64"
    assert updater.platform_key("linux", "aarch64") == "linux-arm64"


def test_expected_digest_and_sha256(tmp_path) -> None:
    assert updater.expected_digest({"digest": "sha256:" + "b" * 64}) == "b" * 64
    assert updater.expected_digest({"digest": "sha256:short"}) == ""
    assert updater.expected_digest({}) == ""
    path = tmp_path / "f.bin"
    path.write_bytes(b"hello")
    assert updater.sha256_file(path) == hashlib.sha256(b"hello").hexdigest()


def test_fetch_latest_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        updater.urllib.request, "urlopen", lambda *a, **k: _Resp(json.dumps(RELEASE).encode())
    )
    assert updater.fetch_latest()["tag_name"] == "v9.9.9"

    monkeypatch.setattr(
        updater.urllib.request, "urlopen", lambda *a, **k: _Resp(b'{"assets": []}')
    )
    with pytest.raises(updater.UpdateError):
        updater.fetch_latest()

    def boom(*a, **k):  # noqa: ANN002
        raise OSError("offline")

    monkeypatch.setattr(updater.urllib.request, "urlopen", boom)
    with pytest.raises(updater.UpdateError):
        updater.fetch_latest()


def test_download_asset_verifies_digest(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    payload = b"binary-content"
    digest = hashlib.sha256(payload).hexdigest()
    asset = {
        "name": "campusnet-x.exe",
        "browser_download_url": "https://example.test/campusnet-x.exe",
        "digest": "sha256:" + digest,
    }
    monkeypatch.setattr(updater.urllib.request, "urlopen", lambda *a, **k: _Resp(payload))
    progress: list[tuple[int, int]] = []
    result = updater.download_asset(asset, tmp_path, on_progress=lambda d, t: progress.append((d, t)))
    assert result["verified"] is True and result["size"] == len(payload)
    assert (tmp_path / "campusnet-x.exe").read_bytes() == payload
    assert progress and progress[-1] == (len(payload), len(payload))


def test_download_asset_digest_mismatch_and_no_digest(tmp_path, monkeypatch) -> None:
    asset = {
        "name": "campusnet-x.exe",
        "browser_download_url": "https://example.test/campusnet-x.exe",
        "digest": "sha256:" + "0" * 64,
    }
    monkeypatch.setattr(updater.urllib.request, "urlopen", lambda *a, **k: _Resp(b"data"))
    with pytest.raises(updater.UpdateError) as excinfo:
        updater.download_asset(asset, tmp_path)
    assert "sha256 校验失败" in str(excinfo.value)
    assert not (tmp_path / "campusnet-x.exe").exists()
    assert not (tmp_path / "campusnet-x.exe.part").exists()

    asset["digest"] = ""
    result = updater.download_asset(asset, tmp_path)
    assert result["verified"] is False and (tmp_path / "campusnet-x.exe").exists()


def test_download_asset_rejects_bad_url_and_download_error(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(updater.UpdateError):
        updater.download_asset({"name": "x", "browser_download_url": "http://insecure/x"}, tmp_path)
    with pytest.raises(updater.UpdateError):
        updater.download_asset({"name": "x", "browser_download_url": "https://x/y"}, tmp_path)

    def boom(*a, **k):  # noqa: ANN002
        raise OSError("reset")

    monkeypatch.setattr(updater.urllib.request, "urlopen", boom)
    with pytest.raises(updater.UpdateError):
        updater.download_asset(
            {"name": "x", "browser_download_url": "https://x/y", "digest": ""}, tmp_path
        )
    assert not (tmp_path / "x.part").exists()


def test_cli_update_check_and_json(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    monkeypatch.setattr(updater, "fetch_latest", lambda api=updater.UPDATE_API, timeout=15.0: RELEASE)
    monkeypatch.setattr(updater, "platform_key", lambda *a: "windows-x64")
    assert cli.main(["update"]) == 0
    out = capsys.readouterr().out
    assert "最新发布: 9.9.9" in out and "windows-x64.exe" in out

    assert cli.main(["update", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["latest"] == "9.9.9" and payload["asset"].endswith("windows-x64.exe")
    assert payload["newer"] is True and payload["platform"] == "windows-x64"


def test_cli_update_download_and_failures(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, tmp_path
) -> None:
    monkeypatch.setattr(updater, "fetch_latest", lambda api=updater.UPDATE_API, timeout=15.0: RELEASE)
    monkeypatch.setattr(updater, "platform_key", lambda *a: "windows-x64")
    seen: dict = {}

    def fake_download(asset, dest, timeout=60.0):  # noqa: ANN001
        seen.update(asset=asset, dest=dest)
        return {"path": str(tmp_path / asset["name"]), "size": 10, "sha256": "a" * 64, "verified": True}

    monkeypatch.setattr(updater, "download_asset", fake_download)
    assert cli.main(["update", "--download", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "已下载" in out and "已校验" in out
    assert seen["asset"]["name"].endswith("windows-x64.exe")

    assert cli.main(["update", "--asset", "zip", "--download", str(tmp_path)]) == 0
    assert seen["asset"]["name"].endswith(".zip")

    assert cli.main(["update", "--asset", "nope", "--download", str(tmp_path)]) == 1
    assert "找不到要下载的资产" in capsys.readouterr().err

    def fail_fetch(api=updater.UPDATE_API, timeout=15.0):  # noqa: ANN001, ARG001
        raise updater.UpdateError("连不上 GitHub")

    monkeypatch.setattr(updater, "fetch_latest", fail_fetch)
    assert cli.main(["update"]) == 1
    assert "连不上 GitHub" in capsys.readouterr().err

    monkeypatch.setattr(
        updater, "fetch_latest", lambda api=updater.UPDATE_API, timeout=15.0: RELEASE
    )

    def fail_download(asset, dest, timeout=60.0):  # noqa: ANN001, ARG002
        raise updater.UpdateError("下载失败")

    monkeypatch.setattr(updater, "download_asset", fail_download)
    assert cli.main(["update", "--download", str(tmp_path)]) == 1
    assert "下载失败" in capsys.readouterr().err
