"""README 命令冒烟测试（F6）：锁住「README 里的命令真实可用」。

文档里的命令会漂移：A1 就曾因 README 示例 `docs/openapi.json` 写错路径而翻车。
这里把 README 里所有 `python utils/run.py <子命令>` 抽出来，逐个跑 `--help`
断言退出码 0——子命令改名、删掉，或写成不存在的命令，都会当场变红，
不用等用户照着做才炸。

另一半是**写法**本身：只认 `utils/run.py` 的正则看不见别的调用形式，
`python -m campusnet ...` 那种从仓库根敲不通的写法就漂了很久没人发现。
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
README = REPO_ROOT / "README.md"

# 抽 `python utils/run.py <子命令>` 的第一个词（子命令名）。命令带多行续行或
# 一堆参数都不影响——我们只关心子命令名，`--help` 由它自己解析。
_CMD_RE = re.compile(r"python\s+utils/run\.py\s+([a-z][a-z0-9-]*)")

# 从仓库根跑不通的写法。`python -m campusnet` 需要 PYTHONPATH 指向 project/backend，
# 而 README 是给人照着敲的——上面那个正则只认 utils/run.py，于是这种写法漂了很久
# 没人发现（`add --show-ssid` 那两行就是这样漏的）。
_BAD_INVOCATION_RE = re.compile(r"python\s+-m\s+campusnet\b")


def _readme_subcommands() -> set[str]:
    text = README.read_text(encoding="utf-8")
    return {match.group(1) for match in _CMD_RE.finditer(text)}


def test_readme_lists_expected_commands() -> None:
    """防呆：正则失效或 README 被清空时，抽取结果不能缩水成空集。"""
    subs = _readme_subcommands()
    assert {"serve", "doctor", "add", "check"} <= subs, subs


def test_every_readme_command_help_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    """README 里每个 `python utils/run.py <子命令>` 都能 `--help` 成功退出。

    进程内直接调 cli.main：[sub, "--help"] 与 utils/run.py 的 sys.argv 等价，
    argparse 打印帮助后抛 SystemExit(0)；省掉每个子命令一次 Python 冷启动
    （40 个子命令约 10 秒，单条用例占该文件九成时长）。
    """
    from campusnet import cli

    subs = sorted(_readme_subcommands())
    assert subs, "README 里没抽到任何 `python utils/run.py <子命令>`"
    for sub in subs:
        with pytest.raises(SystemExit) as exc:
            cli.main([sub, "--help"])
        out = capsys.readouterr().out
        assert exc.value.code == 0, (
            f"`python utils/run.py {sub} --help` 退出码 {exc.value.code}\n"
            f"stdout:\n{out[-500:]}"
        )
        assert out, f"`python utils/run.py {sub} --help` 没有输出帮助文本"


def test_readme_has_no_uncopyable_invocation() -> None:
    """README 里的命令要能原样敲。

    `python -m campusnet` 只在 PYTHONPATH 指向 project/backend 时可用，
    而 README 面向的是刚 clone 下来、站在仓库根的人，照抄必失败。
    要指命令行就写 `python utils/run.py <子命令>`。
    """
    bad = [
        line.strip()
        for line in README.read_text(encoding="utf-8").splitlines()
        if _BAD_INVOCATION_RE.search(line)
    ]
    assert not bad, (
        "README 出现从仓库根敲不通的 `python -m campusnet`，"
        "改成 `python utils/run.py <子命令>`：\n" + "\n".join(bad)
    )


# docs-consistency-1：login-mode 连字符写法既不是 CLI 参数也不是账号字段。真正的
# 账号字段是下划线的 login_mode；CLI 的登录方式参数是 add 的位置参数（见 cli/__init__.py）。
_BARE_LOGIN_MODE_RE = re.compile(r"(?<![-\w])login-mode(?![-\w])")


def test_readme_has_no_bare_login_mode_writing() -> None:
    """docs-consistency-1：README 不许再出现裸 `login-mode X` 这种敲不通的写法。"""
    bad = [
        f"{number}: {line.strip()}"
        for number, line in enumerate(README.read_text(encoding="utf-8").splitlines(), 1)
        if _BARE_LOGIN_MODE_RE.search(line)
    ]
    assert not bad, (
        "README 出现裸 `login-mode`（既不是 CLI 参数也不是账号字段）；"
        "账号字段写 `login_mode=...`：\n" + "\n".join(bad)
    )


def test_readme_manual_login_mode_enum_includes_pppoe_dot1x() -> None:
    """docs-consistency-1：手动配置的登录方式枚举要补齐 pppoe / dot1x 并指到对应小节。"""
    rows = [
        line
        for line in README.read_text(encoding="utf-8").splitlines()
        if line.startswith("| 登录方式 |")
    ]
    assert len(rows) == 1, f"README 应有且只有一行「| 登录方式 |」表格行，实际 {len(rows)}"
    row = rows[0]
    for mode in ("pppoe", "dot1x"):
        assert f"`{mode}`" in row, f"「手动配置」登录方式枚举缺 `{mode}`"
    assert "802.1X / PPPoE" in row, "登录方式枚举应注明 pppoe / dot1x 见「802.1X / PPPoE」小节"


def test_readme_discover_example_matches_current_output() -> None:
    """docs-consistency-2：discover 示例要跟当前真实输出一致（Dr.COM / drcom / Windows 驱动脚本）。"""
    text = README.read_text(encoding="utf-8")
    for snippet in (
        "[1] Dr.COM  HTTP 200",
        "建议方式: login_mode=drcom ",
        "campusnet-add-args.json",
        "campusnet-add.py",
    ):
        assert snippet in text, f"README 的 discover 示例缺当前真实输出片段 {snippet!r}"
    assert "Dr.COM / 深澜  HTTP 200" not in text, "README 仍在用过期厂商串 `Dr.COM / 深澜`"
    guide = (REPO_ROOT / "doc" / "自测指南.md").read_text(encoding="utf-8")
    assert "`Dr.COM / 深澜`" not in guide, "doc/自测指南.md 仍在期望过期厂商串 `Dr.COM / 深澜`"
