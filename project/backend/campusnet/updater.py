"""检查并下载 GitHub Release 最新版本（按平台挑资产，校验 sha256）。

doctor 只做「有没有新版本」的提示；这里补上真正下载的一步：
``campusnet update --download [DIR]`` 按本机平台（Windows x64 / Linux x64 /
Linux arm64 / macOS arm64）挑对应的单文件资产，下载完用 GitHub Release API
返回的 ``digest`` 字段（``sha256:<hex>``）校验；没有 digest 时默认拒绝落盘
（可用同名 ``*.sha256`` 旁路资产校验，或显式传 allow_unverified=True）。
下载只允许 github.com / *.githubusercontent.com 的 https 地址，重定向不会
降级到 http，并有字节数上限（审查 P2-11）。下载不会自动替换正在运行的程序。
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any, Callable

from . import probe as probe_mod
from .urlsafe import safe_urlsplit

_STOCK_URLOPEN = urllib.request.urlopen

UPDATE_API = (
    "https://api.github.com/repos/enmingxiong821-cloud/campusnet/releases/latest"
)
TIMEOUT = 15.0
CHUNK = 64 * 1024
MAX_ASSET_BYTES = 500 * 1024 * 1024
_ALLOWED_DOWNLOAD_HOSTS = ("github.com",)
_ALLOWED_DOWNLOAD_SUFFIXES = (".githubusercontent.com",)


def _download_url_ok(url: str) -> bool:
    """下载地址只允许 github.com / *.githubusercontent.com 的 https（审查 P2-11）。"""
    try:
        parts = safe_urlsplit(url)
    except ValueError:
        return False
    if parts.scheme.lower() != "https":
        return False
    host = (parts.hostname or "").lower()
    return host in _ALLOWED_DOWNLOAD_HOSTS or host.endswith(_ALLOWED_DOWNLOAD_SUFFIXES)


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """只跟随到受信任主机的 https 重定向：拒绝被降到 http:// 或跳去任意主机（审查 P2-11）。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102, ANN001
        if not _download_url_ok(newurl):
            raise UpdateError(f"拒绝重定向到不受信任的地址：{newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_download(request: urllib.request.Request, timeout: float):
    opener = urllib.request.build_opener(_HttpsOnlyRedirect())
    return opener.open(request, timeout=timeout)


def _sidecar_digest(
    asset_name: str, assets: list[dict[str, Any]] | None, timeout: float
) -> str:
    """在资产列表里找 ``<name>.sha256`` 旁路校验文件并读出哈希（审查 P2-11）。"""
    if not assets:
        return ""
    want_name = (asset_name + ".sha256").lower()
    sidecar = next(
        (
            item
            for item in assets
            if isinstance(item, dict)
            and str(item.get("name") or "").lower() == want_name
        ),
        None,
    )
    if sidecar is None:
        return ""
    url = str(sidecar.get("browser_download_url") or "")
    if not _download_url_ok(url):
        return ""
    request = urllib.request.Request(url, headers={"User-Agent": "campusnet"})
    try:
        with _open_download(request, timeout) as response:
            text = response.read(4096).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - 旁路文件取不到按「没有 digest」处理
        return ""
    match = re.search(r"\b([0-9a-fA-F]{64})\b", text)
    return match.group(1).lower() if match else ""


class UpdateError(RuntimeError):
    """检查更新或下载失败。"""


def _open_api_request(request: urllib.request.Request, timeout: float):
    """请求 Release API：默认用只认 http(s) 重定向的直连 opener（审查 security-surface-4）。

    urllib.request.urlopen 默认的 opener 带 FTPHandler/FileHandler，且默认重定向放行
    ftp://（302 Location: ftp://host:port 会让本机真去连那个端口）；这里改用与
    probe.build_portal_opener 同口径的 opener。若 urllib.request.urlopen 被替换
    （test_updater 等既有用例靠它打桩），仍走那个注入点。
    """
    urlopen = urllib.request.urlopen
    if urlopen is not _STOCK_URLOPEN:
        return urlopen(request, timeout=timeout)
    opener = probe_mod.build_portal_opener(False, follow=True)
    return opener.open(request, timeout=timeout)


def fetch_latest(api: str = UPDATE_API, timeout: float = TIMEOUT) -> dict[str, Any]:
    request = urllib.request.Request(
        api,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "campusnet"},
    )
    try:
        with _open_api_request(request, timeout) as response:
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
    if name.endswith("windows-arm64.exe"):
        return "windows-arm64"
    if name.endswith("linux-arm64"):
        return "linux-arm64"
    if name.endswith("linux-x64"):
        return "linux-x64"
    if name.endswith("macos-arm64"):
        return "macos-arm64"
    if name.endswith("macos-x64"):
        return "macos-x64"
    if name.endswith(".apk"):
        return "apk"
    if name.endswith(".sha256"):
        return "sha256"
    if name.endswith(".zip"):
        return "zip"
    return "other"


def _is_arm64(arch: str) -> bool:
    """只有真正的 64 位 ARM（aarch64 / arm64）才算 arm64 资产候选。

    审查 ops-platform-2：旧判断 `"arm" in arch` 把 armv7l / armv6l / armv8l
    这类 32 位用户态也归进 arm64，update 会推荐并在树莓派 32 位系统上
    下载跑不了的 linux-arm64 单文件。
    """
    return arch.startswith(("aarch64", "arm64"))


def _darwin_on_apple_silicon() -> bool:
    """x86_64 进程所在的 macOS 是不是 Apple Silicon 硬件（Rosetta 2）。

    审查 ops-platform-6：Apple Silicon 上用 x86_64 解释器经 Rosetta 2 跑时
    platform.machine() 是 x86_64，只看它会把机器判成 macos-x64，而 Release
    没有 macos-x64 资产。用 sysctl 看硬件：
    - sysctl.proc_translated == 1：当前进程正被 Rosetta 转译（硬件是 arm64）；
    - hw.optional.arm64 == 1：硬件支持 arm64（Apple Silicon）。
    都读不到（命令缺失 / 非 macOS / 超时）按「不是」处理，保持 macos-x64。
    """
    for key in ("sysctl.proc_translated", "hw.optional.arm64"):
        try:
            proc = subprocess.run(
                ["sysctl", "-n", key],
                capture_output=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode == 0 and (proc.stdout or b"").strip() == b"1":
            return True
    return False


def platform_key(platform_name: str | None = None, machine: str | None = None) -> str:
    """当前机器的平台键（用于从 Release 资产里挑可运行的预编译产物）。

    审查 ops-platform-3：原来 darwin 分支不看 arch，Intel Mac 也被映射成
    macos-arm64，update 会推荐并下载在本机跑不了的 arm64 单文件。现在按真实
    架构给键：没有对应资产的平台会得到 pick_asset -> None，CLI 如实提示
    「没有找到 <key> 的预编译资产」，而不是匹配到不保证能运行的产物。
    审查 ops-platform-2：arm64 只认 aarch64 / arm64，32 位 ARM 与 32 位
    Windows 不再映射到 64 位资产；审查 ops-platform-6：darwin 在 x86_64
    解释器（Rosetta 2）下再查硬件，Apple Silicon 仍映射 macos-arm64。
    """
    system = (platform_name or sys.platform).lower()
    arch = (machine or platform.machine()).lower()
    if system.startswith("win"):
        if _is_arm64(arch):
            return "windows-arm64"
        if arch in ("x86", "i386", "i686"):
            # 32 位 Windows：没有对应的 Release 资产，别映射到 windows-x64。
            return "windows-x86"
        if arch.startswith("arm"):
            # 32 位 ARM Windows（arm / armv7l）同样没有 windows-arm64 之外的资产。
            return f"windows-{arch}"
        return "windows-x64"
    if system == "darwin":
        if _is_arm64(arch):
            return "macos-arm64"
        if arch in ("x86_64", "amd64", "x64") and _darwin_on_apple_silicon():
            return "macos-arm64"
        return "macos-x64"
    if _is_arm64(arch):
        return "linux-arm64"
    if arch in ("x86_64", "amd64", "x64", ""):
        return "linux-x64"
    # i686 / x86 / armv7l 等其它 32 位或未知架构不映射到 64 位资产（跑不了）。
    return f"linux-{arch}"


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
    assets: list[dict[str, Any]] | None = None,
    allow_unverified: bool = False,
) -> dict[str, Any]:
    """下载资产到 dest_dir 并校验 sha256，返回 {path, size, sha256, verified}。

    审查 P2-11：没有 digest 时默认拒绝落盘（除非显式 allow_unverified=True）；
    传入 assets 时可回退到同名的 ``*.sha256`` 旁路资产；只允许受信任主机的
    https 地址、重定向不降级到 http，并有字节数上限。
    """
    name = Path(str(asset.get("name") or "")).name
    url = str(asset.get("browser_download_url") or "")
    if not name or name in (".", "..") or not _download_url_ok(url):
        raise UpdateError("资产缺少文件名，或下载地址不是受信任的 https 地址")
    want = expected_digest(asset)
    if not want:
        want = _sidecar_digest(name, assets, min(timeout, TIMEOUT))
    if not want and not allow_unverified:
        raise UpdateError(
            "资产缺少 sha256 digest，已拒绝保存未经校验的文件"
            "（确需保存请显式传 allow_unverified=True）"
        )
    dest = Path(dest_dir)
    try:
        dest.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        # 审查 cli-api-15：--download 指到已存在的文件时 mkdir 抛 FileExistsError
        # （不是 UpdateError），cmd_update 只接 UpdateError，会直出 traceback。
        raise UpdateError(f"下载目录不可用（{dest}）：{exc}") from exc
    target = dest / name
    partial = dest / (name + ".part")
    request = urllib.request.Request(url, headers={"User-Agent": "campusnet"})
    try:
        with _open_download(request, timeout) as response, open(partial, "wb") as handle:
            total = int(response.headers.get("Content-Length") or 0)
            if total > MAX_ASSET_BYTES:
                raise UpdateError(f"资产过大（{total} 字节，上限 {MAX_ASSET_BYTES}）")
            done = 0
            while True:
                chunk = response.read(CHUNK)
                if not chunk:
                    break
                done += len(chunk)
                if done > MAX_ASSET_BYTES:
                    raise UpdateError(f"下载超过上限 {MAX_ASSET_BYTES} 字节，已中止")
                handle.write(chunk)
                if on_progress is not None:
                    on_progress(done, total)
    except UpdateError:
        try:
            partial.unlink()
        except OSError:
            pass
        raise
    except Exception as exc:  # noqa: BLE001
        try:
            partial.unlink()
        except OSError:
            pass
        raise UpdateError(f"下载失败：{type(exc).__name__}: {exc}") from exc
    try:
        digest = sha256_file(partial)
    except OSError as exc:
        try:
            partial.unlink()
        except OSError:
            pass
        raise UpdateError(f"下载文件读不了：{exc}") from exc
    if want and digest != want:
        try:
            partial.unlink()
        except OSError:
            pass
        raise UpdateError(f"sha256 校验失败：期望 {want[:12]}… 实际 {digest[:12]}…")
    try:
        os.replace(partial, target)
        size = target.stat().st_size
    except OSError as exc:
        # 审查 cli-api-15：目标被同名目录占住时 os.replace 抛 IsADirectoryError、
        # 无权限时 PermissionError，同样收进 UpdateError 给一行可读错误。
        try:
            partial.unlink()
        except OSError:
            pass
        raise UpdateError(f"保存下载文件失败（{target}）：{exc}") from exc
    return {
        "path": str(target),
        "size": size,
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
