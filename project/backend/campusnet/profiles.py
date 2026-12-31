"""门户适配规则：把「一所学校 = 一段代码」变成「一所学校 = 一条数据」。

规则只允许声明式数据：匹配特征（URL / 正文）、建议的登录模式与密码编码、
表单字段候选、成功与失败标志。**规则里不能有代码**——否则「从远端更新规则」
就等于任意代码执行，这是这类设计最容易踩的坑。

内置规则放在本目录的 profiles/ 下，一个厂商一个文件，按文件名顺序决定优先级
（数字前缀就是顺序）。用户可以用 CAMPUSNET_PROFILES_DIR 指向自己的目录，
同 id 的规则会覆盖内置规则。
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

BUILTIN_DIR = Path(__file__).with_name("profiles")
USER_DIR_ENV = "CAMPUSNET_PROFILES_DIR"


class ProfileError(ValueError):
    """规则文件不合法。"""


@dataclass(frozen=True)
class Profile:
    id: str
    name: str
    match_url: tuple[str, ...] = ()
    match_body: tuple[str, ...] = ()
    login_mode: str = "browser"
    password_mode: str = "plain"
    username_fields: tuple[str, ...] = ()
    password_fields: tuple[str, ...] = ()
    success_markers: tuple[str, ...] = ()
    failure_markers: tuple[str, ...] = ()
    note: str = ""
    source: str = "builtin"
    extra: dict[str, Any] = field(default_factory=dict, compare=False)

    @property
    def tokens(self) -> tuple[str, ...]:
        """用于旧调用方的特征串合集。"""
        return self.match_url + self.match_body

    @property
    def all_tokens(self) -> tuple[str, ...]:
        return self.tokens

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, source: str = "builtin") -> "Profile":
        if not isinstance(data, dict):
            raise ProfileError("规则必须是 JSON 对象")
        identifier = str(data.get("id", "")).strip()
        name = str(data.get("name", "")).strip()
        if not identifier or not name:
            raise ProfileError("规则必须包含 id 与 name")
        mode = str(data.get("login_mode", "browser")).strip() or "browser"
        if mode not in ("http", "srun", "browser", "manual", "eportal", "drcom", "ruijie", "pppoe", "dot1x"):
            raise ProfileError(f"{identifier}: 不支持的 login_mode {mode!r}")
        password_mode = str(data.get("password_mode", "plain")).strip() or "plain"
        if password_mode not in ("plain", "base64", "md5", "md5_base64", "sha256"):
            raise ProfileError(f"{identifier}: 不支持的 password_mode {password_mode!r}")

        def texts(key: str) -> tuple[str, ...]:
            value = data.get(key, [])
            if value is None:
                return ()
            if not isinstance(value, list):
                raise ProfileError(f"{identifier}: {key} 必须是字符串数组")
            return tuple(str(item) for item in value if str(item))

        known = {
            "id",
            "name",
            "match_url",
            "match_body",
            "login_mode",
            "password_mode",
            "username_fields",
            "password_fields",
            "success_markers",
            "failure_markers",
            "note",
        }
        return cls(
            id=identifier,
            name=name,
            match_url=texts("match_url"),
            match_body=texts("match_body"),
            login_mode=mode,
            password_mode=password_mode,
            username_fields=texts("username_fields"),
            password_fields=texts("password_fields"),
            success_markers=texts("success_markers"),
            failure_markers=texts("failure_markers"),
            note=str(data.get("note", "")),
            source=source,
            extra={key: value for key, value in data.items() if key not in known},
        )


def _read_dir_report(directory: Path) -> tuple[list[Profile], list[str]]:
    """逐文件读取规则目录，返回 (成功加载的规则, 每个坏文件的错误说明)。

    审查 storage-config-6：以前任一文件失败就抛 ProfileError 让调用方把整个
    目录丢弃，用户目录里一个坏文件（GBK/BOM/坏 JSON）会让同目录其它合法规则
    全部失效。这里改为坏文件单独记错误、跳过它继续读其余文件。
    读取用 utf-8-sig 兼容 Windows 记事本保存的 UTF-8 BOM。
    """
    if not directory.is_dir():
        return [], []
    loaded: list[Profile] = []
    errors: list[str] = []
    for path in sorted(directory.glob("*.json")):
        try:
            raw = json.loads(path.read_text(encoding="utf-8-sig"))
            loaded.append(Profile.from_dict(raw, source=path.name))
        except (OSError, ValueError, RecursionError) as exc:
            # 审查 storage-config-3：UnicodeDecodeError（记事本/ANSI 存成 GBK 的
            # 中文规则）与 json.JSONDecodeError 都是 ValueError；超深嵌套 JSON 抛
            # RecursionError。逐文件收进 errors，不再让解码错误逃出 load_profiles。
            errors.append(f"{path.name} 读取失败：{exc}")
    return loaded, errors


def _read_dir(directory: Path) -> list[Profile]:
    """读取规则目录；任一文件失败即抛 ProfileError（显式目录 / 内置目录语义）。"""
    loaded, errors = _read_dir_report(directory)
    if errors:
        raise ProfileError(errors[0])
    return loaded


def user_dir() -> Path | None:
    override = os.environ.get(USER_DIR_ENV, "").strip()
    return Path(override).expanduser() if override else None


def load_profiles(directory: Path | None = None) -> list[Profile]:
    """内置规则 + 用户规则；同 id 时用户规则覆盖内置规则，其余按文件名顺序。

    审查 storage-config-6：用户目录逐文件容错——坏文件只跳过它自己，同目录
    其余合法规则照常生效；显式传入的目录仍按「打包问题」语义抛 ProfileError。
    """
    if directory is not None:
        return _read_dir(directory)
    ordered = _read_dir(BUILTIN_DIR)
    extra = user_dir()
    if extra is not None:
        user_items, _user_errors = _read_dir_report(extra)
        overrides = {item.id: item for item in user_items}
        if overrides:
            ordered = [overrides.pop(item.id, item) for item in ordered] + list(
                overrides.values()
            )
    return ordered


def identify(
    html_text: str, url: str = "", profiles: Iterable[Profile] | None = None
) -> tuple[Profile | None, str]:
    """按顺序匹配；返回命中的规则与命中的特征串。"""
    body = (html_text or "").lower()
    target = (url or "").lower()
    for profile in profiles if profiles is not None else load_profiles():
        for token in profile.match_url:
            if token.lower() in target:
                return profile, token
        for token in profile.match_body:
            if token.lower() in body:
                return profile, token
    return None, ""


def validate_all(directory: Path | None = None) -> tuple[list[Profile], list[str]]:
    """加载全部规则并返回 (规则, 错误列表)；供 CLI 与测试使用。

    审查 storage-config-6：同时显式校验用户目录，把每个坏文件的错误放进
    errors（profiles --validate 据此退出非 0），不再静默跳过。
    审查 review7 storage-config-4：CAMPUSNET_PROFILES_DIR 指到不存在/不是目录的
    路径同样记 error（以前静默通过、自检全绿）；用户目录内两个文件同 id 也报重复
    （以前先被 dict 折叠成一条，--validate 看不到前一条被悄悄覆盖）。
    """
    errors: list[str] = []
    if directory is not None:
        items, errors = _read_dir_report(directory)
    else:
        try:
            items = _read_dir(BUILTIN_DIR)
        except ProfileError as exc:
            return [], [str(exc)]
        extra = user_dir()
        if extra is not None:
            if not extra.is_dir():
                errors.append(f"用户规则目录不存在或不是目录：{extra}")
            else:
                user_items, user_errors = _read_dir_report(extra)
                errors.extend(user_errors)
                counts: dict[str, int] = {}
                for item in user_items:
                    counts[item.id] = counts.get(item.id, 0) + 1
                for identifier, count in counts.items():
                    if count > 1:
                        errors.append(
                            f"规则 id 重复：{identifier}（用户规则目录内有 {count} 条同 id 规则）"
                        )
                overrides = {item.id: item for item in user_items}
                if overrides:
                    items = [overrides.pop(item.id, item) for item in items] + list(
                        overrides.values()
                    )
    seen: set[str] = set()
    for item in items:
        if item.id in seen:
            errors.append(f"规则 id 重复：{item.id}")
        seen.add(item.id)
        if not item.tokens:
            errors.append(f"{item.id}: 没有 match_url / match_body，永远不会命中")
    return items, errors
