"""检查并下载 GitHub Release 最新版本（按平台挑资产，校验 sha256）。

doctor 只做「有没有新版本」的提示；这里补上真正下载的一步：
``campusnet update --download [DIR]`` 按本机平台（Windows x64 / Linux x64 /
Linux arm64 / macOS arm64）挑对应的单文件资产，下载完用 GitHub Release API
返回的 ``digest`` 字段（``sha256:<hex>``）校验；没有 digest 时如实标注未校验，
可再用仓库里的 ``*.zip.sha256`` 人工对照。下载不会自动替换正在运行的程序。
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
import urllib.request
from pathlib import Path
from typing import Any, Callable

UPDATE_API = (
    "https://api.github.com/repos/enmingxiong821-cloud/campusnet/releases/latest"
)
TIMEOUT = 15.0
CHUNK = 64 * 1024


class UpdateError(RuntimeError):
    """检查更新或下载失败。"""


def fetch_latest(api: str = UPDATE_API, timeout: float = TIMEOUT) -> dict[str, Any]:
    request = urllib.request.Request(
        api,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "campusnet"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(2_000_000)
        data = json.loads(raw.decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001 - 调用方按 UpdateError 统一处理
        raise UpdateError(f"获取最新 Release 失败：{type(exc).__name__}: {exc}") from exc
    if not isinstance(data, dict) or not str(data.get("tag_name") or "").strip():
        raise UpdateError("Release 响应缺少 tag_name")
    return data


def asset_platform_key(asset_name: str) -> str:
    """资产文件名 → 平台键；认不出返回 other。"""
    name = (asset_name or "").lower()
    if name.endswith("windows-x64.exe"):
        return "windows-x64"
    if name.endswith("linux-arm64"):
        return "linux-arm64"
    if name.endswith("linux-x64"):
        return "linux-x64"
    if name.endswith("macos-arm64"):
        return "macos-arm64"
    if name.endswith(".apk"):
        return "apk"
    if name.endswith(".sha256"):
        return "sha256"
    if name.endswith(".zip"):
        return "zip"
    return "other"


def platform_key(platform_name: str | None = None, machine: str | None = None) -> str:
    system = (platform_name or sys.platform).lower()
    arch = (machine or platform.machine()).lower()
    if system.startswith("win"):
        return "windows-x64"
    if system == "darwin":
        return "macos-arm64"
    if "arm" in arch or "aarch64" in arch:
        return "linux-arm64"
    return "linux-x64"


def pick_asset(assets: list[dict[str, Any]], key: str) -> dict[str, Any] | None:
    for asset in assets:
        if asset_platform_key(str(asset.get("name", ""))) == key:
            return asset
    return None


def pick_by_name(assets: list[dict[str, Any]], needle: str) -> dict[str, Any] | None:
    low = (needle or "").strip().lower()
    if not low:
        return None
    for asset in assets:
        if low in str(asset.get("name", "")).lower():
            return asset
    return None


def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def expected_digest(asset: dict[str, Any]) -> str:
    """GitHub asset 的 digest 字段形如 ``sha256:<hex>``；没有或格式不对返回空串。"""
    raw = str(asset.get("digest") or "").strip().lower()
    if raw.startswith("sha256:") and len(raw.split(":", 1)[1]) == 64:
        return raw.split(":", 1)[1]
    return ""


def download_asset(
    asset: dict[str, Any],
    dest_dir: Path | str,
    *,
    timeout: float = 60.0,
    on_progress: Callable[[int, int], None] | None = None,
) -> dict[str, Any]:
    """下载资产到 dest_dir 并校验 sha256，返回 {path, size, sha256, verified}。"""
    name = Path(str(asset.get("name") or "")).name
    url = str(asset.get("browser_download_url") or "")
    if not name or not url.lower().startswith("https://"):
        raise UpdateError("资产缺少文件名或 https 下载地址")
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / name
    partial = dest / (name + ".part")
    request = urllib.request.Request(url, headers={"User-Agent": "campusnet"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response, open(
            partial, "wb"
        ) as handle:
            total = int(response.headers.get("Content-Length") or 0)
            done = 0
            while True:
                chunk = response.read(CHUNK)
                if not chunk:
                    break
                handle.write(chunk)
                done += len(chunk)
                if on_progress is not None:
                    on_progress(done, total)
    except Exception as exc:  # noqa: BLE001
        try:
            partial.unlink()
        except OSError:
            pass
        raise UpdateError(f"下载失败：{type(exc).__name__}: {exc}") from exc
    digest = sha256_file(partial)
    want = expected_digest(asset)
    if want and digest != want:
        try:
            partial.unlink()
        except OSError:
            pass
        raise UpdateError(f"sha256 校验失败：期望 {want[:12]}… 实际 {digest[:12]}…")
    os.replace(partial, target)
    return {
        "path": str(target),
        "size": target.stat().st_size,
        "sha256": digest,
        "verified": bool(want),
    }


def summarize(release: dict[str, Any]) -> dict[str, Any]:
    """把 Release JSON 折成 CLI/JSON 输出用的摘要。"""
    assets = [item for item in release.get("assets", []) if isinstance(item, dict)]
    return {
        "tag": str(release.get("tag_name") or "").strip(),
        "name": str(release.get("name") or ""),
        "html_url": str(release.get("html_url") or ""),
        "published_at": str(release.get("published_at") or ""),
        "assets": [
            {
                "name": str(item.get("name") or ""),
                "size": int(item.get("size") or 0),
                "platform": asset_platform_key(str(item.get("name") or "")),
                "digest": expected_digest(item),
                "url": str(item.get("browser_download_url") or ""),
                "raw": item,
            }
            for item in assets
        ],
    }
