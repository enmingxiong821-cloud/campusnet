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


GH_URL = "https://github.com/enmingxiong821-cloud/campusnet/releases/download/v9.9.9/"


def _patch_download(monkeypatch: pytest.MonkeyPatch, opener) -> None:  # noqa: ANN001
    monkeypatch.setattr(updater, "_open_download", opener)


def test_download_asset_verifies_digest(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    payload = b"binary-content"
    digest = hashlib.sha256(payload).hexdigest()
    asset = {
        "name": "campusnet-x.exe",
        "browser_download_url": GH_URL + "campusnet-x.exe",
        "digest": "sha256:" + digest,
    }
    _patch_download(monkeypatch, lambda request, timeout=60.0: _Resp(payload))
    progress: list[tuple[int, int]] = []
    result = updater.download_asset(asset, tmp_path, on_progress=lambda d, t: progress.append((d, t)))
    assert result["verified"] is True and result["size"] == len(payload)
    assert (tmp_path / "campusnet-x.exe").read_bytes() == payload
    assert progress and progress[-1] == (len(payload), len(payload))


def test_download_asset_digest_mismatch_and_no_digest(tmp_path, monkeypatch) -> None:
    asset = {
        "name": "campusnet-x.exe",
        "browser_download_url": GH_URL + "campusnet-x.exe",
        "digest": "sha256:" + "0" * 64,
    }
    _patch_download(monkeypatch, lambda request, timeout=60.0: _Resp(b"data"))
    with pytest.raises(updater.UpdateError) as excinfo:
        updater.download_asset(asset, tmp_path)
    assert "sha256 校验失败" in str(excinfo.value)
    assert not (tmp_path / "campusnet-x.exe").exists()
    assert not (tmp_path / "campusnet-x.exe.part").exists()

    # 审查 P2-11：缺 digest 默认拒绝落盘，只有显式 allow_unverified 才保存
    asset["digest"] = ""
    with pytest.raises(updater.UpdateError) as excinfo:
        updater.download_asset(asset, tmp_path)
    assert "缺少 sha256 digest" in str(excinfo.value)
    assert not (tmp_path / "campusnet-x.exe").exists()
    result = updater.download_asset(asset, tmp_path, allow_unverified=True)
    assert result["verified"] is False and (tmp_path / "campusnet-x.exe").exists()


def test_download_asset_rejects_bad_url_and_download_error(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(updater.UpdateError):
        updater.download_asset({"name": "x", "browser_download_url": "http://insecure/x"}, tmp_path)
    with pytest.raises(updater.UpdateError):
        updater.download_asset({"name": "x", "browser_download_url": "https://x/y"}, tmp_path)
    # 审查 P2-11：只认 github.com / *.githubusercontent.com，后缀伪装与 http 都拒绝
    for bad in (
        "https://notgithub.com/y",
        "https://github.com.evil.test/y",
        "https://evilgithubusercontent.com/y",
        "http://github.com/y",
        "ftp://github.com/y",
    ):
        with pytest.raises(updater.UpdateError):
            updater.download_asset(
                {"name": "x", "browser_download_url": bad, "digest": "sha256:" + "a" * 64},
                tmp_path,
            )

    def boom(request, timeout=60.0):  # noqa: ANN001, ARG001
        raise OSError("reset")

    _patch_download(monkeypatch, boom)
    with pytest.raises(updater.UpdateError):
        updater.download_asset(
            {
                "name": "x",
                "browser_download_url": GH_URL + "x",
                "digest": "sha256:" + hashlib.sha256(b"data").hexdigest(),
            },
            tmp_path,
        )
    assert not (tmp_path / "x.part").exists()


def test_download_asset_uses_sha256_sidecar(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    """审查 P2-11：资产没有 digest 时回退到同名 .sha256 旁路文件校验。"""
    payload = b"zip-payload"
    digest = hashlib.sha256(payload).hexdigest()
    asset = {"name": "campusnet-9.9.9.zip", "browser_download_url": GH_URL + "campusnet-9.9.9.zip"}
    sidecar = {
        "name": "campusnet-9.9.9.zip.sha256",
        "browser_download_url": GH_URL + "campusnet-9.9.9.zip.sha256",
    }
    seen: list[str] = []

    def opener(request, timeout=60.0):  # noqa: ANN001, ARG001
        seen.append(request.full_url)
        if request.full_url.endswith(".sha256"):
            return _Resp(f"{digest}  campusnet-9.9.9.zip\n".encode())
        return _Resp(payload)

    _patch_download(monkeypatch, opener)
    result = updater.download_asset(asset, tmp_path, assets=[asset, sidecar])
    assert result["verified"] is True
    assert (tmp_path / "campusnet-9.9.9.zip").read_bytes() == payload
    assert any(url.endswith(".sha256") for url in seen)

    # 旁路文件里的哈希对不上 → 拒绝落盘
    bad = {"name": "campusnet-9.9.9.zip", "browser_download_url": GH_URL + "campusnet-9.9.9.zip",
           "digest": ""}
    _patch_download(
        monkeypatch,
        lambda request, timeout=60.0: _Resp(
            (f"{'0' * 64}  x\n" if request.full_url.endswith(".sha256") else payload).encode()
        ),
    )
    with pytest.raises(updater.UpdateError):
        updater.download_asset(bad, tmp_path / "bad", assets=[bad, sidecar])
    assert not (tmp_path / "bad" / "campusnet-9.9.9.zip").exists()


def test_download_asset_rejects_untrusted_redirect(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    """审查 P2-11：重定向只允许受信任主机的 https，禁止 http 降级。"""
    import urllib.request

    handler = updater._HttpsOnlyRedirect()
    req = urllib.request.Request(GH_URL + "x")
    for bad in ("http://github.com/x", "https://evil.example/x", "http://objects.githubusercontent.com/x"):
        with pytest.raises(updater.UpdateError):
            handler.redirect_request(req, None, 302, "Found", {}, bad)
    ok = handler.redirect_request(
        req, None, 302, "Found", {}, "https://objects.githubusercontent.com/x"
    )
    assert ok.full_url == "https://objects.githubusercontent.com/x"


def test_download_asset_size_limit(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    """审查 P2-11：下载有字节上限，超限中止且不留 .part。"""
    asset = {
        "name": "big.exe",
        "browser_download_url": GH_URL + "big.exe",
        "digest": "sha256:" + hashlib.sha256(b"x" * 32).hexdigest(),
    }
    monkeypatch.setattr(updater, "MAX_ASSET_BYTES", 16)
    _patch_download(monkeypatch, lambda request, timeout=60.0: _Resp(b"x" * 32))
    with pytest.raises(updater.UpdateError):
        updater.download_asset(asset, tmp_path)
    assert not (tmp_path / "big.exe.part").exists() and not (tmp_path / "big.exe").exists()

    class _NoLength:
        headers: dict = {}

        def read(self, n: int = -1) -> bytes:  # noqa: ARG002
            return b"x" * 32

        def __enter__(self):
            return self

        def __exit__(self, *args):  # noqa: ANN002
            return False

    _patch_download(monkeypatch, lambda request, timeout=60.0: _NoLength())
    with pytest.raises(updater.UpdateError):
        updater.download_asset(asset, tmp_path)
    assert not (tmp_path / "big.exe.part").exists()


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

    def fake_download(asset, dest, timeout=60.0, **kwargs):  # noqa: ANN001, ANN003
        seen.update(asset=asset, dest=dest, kwargs=kwargs)
        return {"path": str(tmp_path / asset["name"]), "size": 10, "sha256": "a" * 64, "verified": True}

    monkeypatch.setattr(updater, "download_asset", fake_download)
    assert cli.main(["update", "--download", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "已下载" in out and "已校验" in out
    assert seen["asset"]["name"].endswith("windows-x64.exe")
    # security-surface-6：CLI 必须把 Release 的完整资产列表传给 download_asset，
    # *.sha256 旁路回退才会生效
    passed = seen["kwargs"].get("assets")
    assert isinstance(passed, list)
    assert any(item["name"].endswith(".zip.sha256") for item in passed)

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

    def fail_download(asset, dest, timeout=60.0, **kwargs):  # noqa: ANN001, ARG002, ANN003
        raise updater.UpdateError("下载失败")

    monkeypatch.setattr(updater, "download_asset", fail_download)
    assert cli.main(["update", "--download", str(tmp_path)]) == 1
    assert "下载失败" in capsys.readouterr().err


def test_cli_update_download_uses_sidecar_assets(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, tmp_path
) -> None:
    """security-surface-6：CLI 下载没有 digest 的资产时能走 *.sha256 旁路校验。"""
    payload = b"zip-payload"
    digest = hashlib.sha256(payload).hexdigest()
    release = {
        "tag_name": "v9.9.9",
        "name": "x",
        "html_url": "https://github.com/enmingxiong821-cloud/campusnet/releases/tag/v9.9.9",
        "published_at": "",
        "assets": [
            {
                "name": "campusnet-9.9.9.zip",
                "size": len(payload),
                "browser_download_url": GH_URL + "campusnet-9.9.9.zip",
                "digest": "",
            },
            {
                "name": "campusnet-9.9.9.zip.sha256",
                "size": 87,
                "browser_download_url": GH_URL + "campusnet-9.9.9.zip.sha256",
                "digest": "",
            },
        ],
    }
    monkeypatch.setattr(
        updater, "fetch_latest", lambda api=updater.UPDATE_API, timeout=15.0: release
    )
    monkeypatch.setattr(updater, "platform_key", lambda *a: "windows-x64")

    def opener(request, timeout=60.0):  # noqa: ANN001, ARG001
        if request.full_url.endswith(".sha256"):
            return _Resp(f"{digest}  campusnet-9.9.9.zip\n".encode())
        return _Resp(payload)

    _patch_download(monkeypatch, opener)
    assert cli.main(["update", "--asset", "zip", "--download", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "已下载" in out and "已校验" in out
    assert (tmp_path / "campusnet-9.9.9.zip").read_bytes() == payload


def test_download_asset_wraps_directory_and_replace_errors(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 cli-api-15：--download 目标是文件 / 被同名目录占住时抛 UpdateError 而非 OSError。"""
    payload = b"data"
    asset = {
        "name": "campusnet-x.exe",
        "browser_download_url": GH_URL + "campusnet-x.exe",
        "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
    }
    blocker = tmp_path / "not-a-dir.txt"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(updater.UpdateError) as excinfo:
        updater.download_asset(asset, blocker)
    assert "下载目录不可用" in str(excinfo.value)

    # 目标文件名被同名目录占住：os.replace 的 OSError 也要包成 UpdateError
    dest = tmp_path / "out"
    (dest / asset["name"]).mkdir(parents=True)
    _patch_download(monkeypatch, lambda request, timeout=60.0: _Resp(payload))
    with pytest.raises(updater.UpdateError) as excinfo:
        updater.download_asset(asset, dest)
    assert "保存下载文件失败" in str(excinfo.value)
    assert not (dest / (asset["name"] + ".part")).exists()


def test_cli_update_download_bad_dest_reports_friendly_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, tmp_path
) -> None:
    """审查 cli-api-15：`update --download <已存在的文件>` 一行错误 + 退出码 1，无 traceback。"""
    digest = hashlib.sha256(b"data").hexdigest()
    release = {
        "tag_name": "v9.9.9",
        "name": "x",
        "html_url": "https://github.com/enmingxiong821-cloud/campusnet/releases/tag/v9.9.9",
        "published_at": "",
        "assets": [
            {
                "name": "campusnet-9.9.9-windows-x64.exe",
                "size": 4,
                "browser_download_url": GH_URL + "campusnet-9.9.9-windows-x64.exe",
                "digest": "sha256:" + digest,
            }
        ],
    }
    monkeypatch.setattr(
        updater, "fetch_latest", lambda api=updater.UPDATE_API, timeout=15.0: release
    )
    monkeypatch.setattr(updater, "platform_key", lambda *a: "windows-x64")

    blocker = tmp_path / "README.md"
    blocker.write_text("not a directory", encoding="utf-8")
    rc = cli.main(["update", "--download", str(blocker)])
    err = capsys.readouterr().err
    assert rc == 1 and "下载目录不可用" in err
    assert "Traceback" not in err
