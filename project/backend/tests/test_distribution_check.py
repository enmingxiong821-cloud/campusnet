"""发布内容检查器使用合成样例，不能引入真实账号或密钥。"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "distribution_check", ROOT / "utils/check_distribution.py"
)
assert SPEC is not None and SPEC.loader is not None
scanner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scanner)


@pytest.mark.parametrize(
    "content,rule",
    [
        ('password="example-secret-value"', "疑似明文凭据"),
        ("TOKEN=example_test_token", "疑似明文凭据"),
        ('密码: "realpass"', "疑似明文凭据"),
        ('口令："example-secret"', "疑似明文凭据"),
        ("令牌='example-token'", "疑似明文凭据"),
        ("student=2012345678", "疑似学号"),
        ("phone=13800000000", "疑似手机号"),
    ],
)
def test_distribution_scan_reports_synthetic_values(tmp_path, content, rule):
    relative = Path("example.py")
    (tmp_path / relative).write_text(content, encoding="utf-8")
    assert rule in scanner.scan_file(tmp_path, relative)


@pytest.mark.parametrize(
    "content",
    [
        r"C:\Users\alice\Desktop\campusnet",
        "C:/Users/Bob/AppData/Roaming/x",
        r"cd C:\Users\张三\桌面",
        # 审查 P3-54：macOS / Linux 家目录真实路径同样要报
        "/Users/alice/Desktop/campusnet",
        "cd /home/bob/project",
        "path=/Users/张三/桌面",
    ],
)
def test_distribution_scan_reports_local_user_path(tmp_path, content):
    relative = Path("doc.md")
    (tmp_path / relative).write_text(content, encoding="utf-8")
    assert "疑似本机用户路径" in scanner.scan_file(tmp_path, relative)


@pytest.mark.parametrize(
    "content",
    [
        r"C:\Users\<user>\Desktop\campusnet",
        r"cd %USERPROFILE%\Desktop\campusnet",
        r"$env:USERPROFILE\Desktop",
        r"C:\Users\xxx\Desktop",
        "/Users/campusnet",
        r"campusnet\\docs\\Users\\readme",
        "/home/user/project",
        "/home/<user>/project",
        "/Users/xxx/Desktop",
        # 键盘按键写法不是家目录路径（大小写敏感的 Unix 分支不该误伤）
        "快捷键 /Home/End 移到行尾",
        "https://example.com/home/docs",
    ],
)
def test_distribution_scan_ignores_placeholder_user_paths(tmp_path, content):
    relative = Path("doc.md")
    (tmp_path / relative).write_text(content, encoding="utf-8")
    assert scanner.scan_file(tmp_path, relative) == []


def test_distribution_scan_reports_host_identifiers(tmp_path):
    """dev-process-3/4：SID 与门户 XML 的 <UserId> 域账号形态不得随分发文件回流。

    样例在运行时拼接，避免测试源码本身写出可被同一正则命中的字面量。
    """
    relative = Path("doc/自测指南.md")
    (tmp_path / "doc").mkdir()
    sid = "S-1-5-" + "21-1-2-3-4-1001"
    host_xml = "<UserId>" + "DESKTOP-FAKE" + chr(92) + "user</UserId>"
    (tmp_path / relative).write_text(sid, encoding="utf-8")
    assert "疑似本机 SID/主机名标识" in scanner.scan_file(tmp_path, relative)
    (tmp_path / relative).write_text(host_xml, encoding="utf-8")
    assert "疑似本机 SID/主机名标识" in scanner.scan_file(tmp_path, relative)
    # 占位写法不算命中
    (tmp_path / relative).write_text("<SID> 与 <主机名> 只是占位", encoding="utf-8")
    assert scanner.scan_file(tmp_path, relative) == []


def test_distribution_scan_ignores_nonliteral_code(tmp_path):
    relative = Path("module.py")
    (tmp_path / relative).write_text(
        "password=args.password\npassword=crypto.encode_password(value)\n",
        encoding="utf-8",
    )
    assert scanner.scan_file(tmp_path, relative) == []


def test_local_identifiers_come_from_private_list(tmp_path):
    """真实内网地址这类标识走本地清单，公开仓库里不留硬编码。"""
    (tmp_path / "utils").mkdir()
    (tmp_path / "utils" / "local_sensitive.txt").write_text(
        "# 注释行\n172\\.26\\.1\\.1\n", encoding="utf-8"
    )
    relative = Path("example.py")
    (tmp_path / relative).write_text(
        "portal=http://172.26.1.1/eportal\n", encoding="utf-8"
    )

    patterns = scanner.load_local_patterns(tmp_path)
    findings = scanner.scan_file(tmp_path, relative, local=patterns)

    assert patterns
    assert findings == ["本地敏感标识 #1"]


def test_missing_local_list_is_not_an_error(tmp_path):
    assert scanner.load_local_patterns(tmp_path) == []


def test_distribution_scan_rejects_sensitive_filename(tmp_path):
    assert scanner.scan_file(tmp_path, Path("database/private.db")) == ["敏感文件名"]
    assert scanner.scan_file(tmp_path, Path("database/campusnet.lock")) == [
        "敏感文件名"
    ]


@pytest.mark.parametrize(
    "name",
    [
        # round5 dev-process-6：与 release.yml「校验包内无凭据」及 CONTRIBUTING 红线同口径
        "project/mobile/android/key.properties",
        "ci-release.jks",
        "release.keystore",
        ".coverage",
        "debug.log",
        "app-release.apk",
        "app-release.aab",
    ],
)
def test_distribution_scan_rejects_signing_material_and_build_outputs(tmp_path, name):
    """签名口令、密钥库、覆盖率/日志与移动端构建产物都按敏感文件名拦下。"""
    assert scanner.scan_file(tmp_path, Path(name)) == ["敏感文件名"]


def test_dependency_lockfiles_escape_only_the_name_rule(tmp_path):
    """pubspec.lock 这类依赖锁文件必须入库，不该被 `.lock` 后缀误伤。

    豁免的只是名字规则——内容规则照旧，否则往锁文件里塞个手机号就能绕过去。
    """
    relative = Path("project/mobile/pubspec.lock")
    (tmp_path / relative.parent).mkdir(parents=True)
    (tmp_path / relative).write_text("packages: {}\n", encoding="utf-8")
    assert scanner.scan_file(tmp_path, relative) == []

    (tmp_path / relative).write_text("phone: 13800000000\n", encoding="utf-8")
    assert scanner.scan_file(tmp_path, relative) == ["疑似手机号"]


def test_fixture_exemption_does_not_exempt_phone_number(tmp_path):
    relative = Path("utils/mock_portal.py")
    (tmp_path / relative.parent).mkdir()
    (tmp_path / relative).write_text(
        'password="example-secret-value"\nphone=13800000000', encoding="utf-8"
    )
    assert scanner.scan_file(tmp_path, relative, fixture=True) == ["疑似手机号"]


def test_distribution_source_covers_every_shipped_file():
    """扫描面必须与发布流水线实际收进包的文件对齐。

    这里原来断言的是「`doc/自测指南.md` 不在扫描面内」——而 release.yml 明确把它
    `cp` 进了包。漏掉一个确实会发出去的文件，等于给它开一个绕过敏感串检查的后门：
    install.sh、packaging/、更新日志这些当时全在门外面。
    """
    kept = [
        "project/backend/campusnet/probe.py",
        "install.sh",
        "install.ps1",
        "install.bat",
        "Dockerfile",
        "docker-compose.yml",
        "docker-compose.tailscale.yml",
        "packaging/campusnet.spec",
        "doc/自测指南.md",
        "doc/深度研究-隐身反检测与门户协议.md",
        "doc/images/console.png",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "database/schema.sql",
        # round5 dev-process-4：plugins/ 随源码 zip 发（README 指向 plugins/README.md），
        # 进包就必须进扫描面，否则插件脚本会绕过凭据与敏感内容检查。
        "plugins/README.md",
        "plugins/notify_echo/plugin.json",
        "plugins/notify_echo/main.py",
    ]
    for relative in kept:
        assert scanner.is_distribution_source(Path(relative)), relative


def test_distribution_source_excludes_repo_only_files():
    """留在仓库里、不进包的东西不要白扫一遍（内部文档还带本机绝对路径）。

    review6 dev-process-1：utils/mock_portal.py 随源码 zip 发（release.yml 的
    `cp -r project utils plugins …`），不再是「留在仓库里」的样本，已移到扫描面。
    """
    skipped = [
        "project/backend/tests/test_probe.py",
        "utils/_tmp/portal.js",
        "utils/tmp/capture.py",
        "doc/工作状态存档.md",
        "doc/实施方案.md",
        "doc/后续步骤.md",
        ".github/workflows/ci.yml",
        "CHANGELOG.md.bak",
    ]
    for relative in skipped:
        assert not scanner.is_distribution_source(Path(relative)), relative


def test_config_example_matches_real_settings_and_says_not_read():
    """审查 P2-52：示例配置必须与真实 settings 白名单一一对应，并写明当前版本不读取。

    原来的键名（interval_seconds / probe_urls / portal_reference…）源码里根本不认，
    文件头却写着「复制后按需修改」，用户改完静默无效；interval_seconds: 60 也和
    实际默认 15 秒矛盾。这份文件随发布包与镜像分发，写错就是在误导用户。
    """
    yaml = pytest.importorskip("yaml")
    from campusnet import monitor, server

    text = (ROOT / "database" / "config.example.yml").read_text(encoding="utf-8")
    assert "不读取" in text
    assert "复制为" not in text
    data = yaml.safe_load(text)
    assert isinstance(data, dict)
    assert set(data) == set(server._SETTING_KINDS), "键名应与 server._SETTING_KINDS 完全一致"
    assert data["interval"] == monitor.DEFAULT_INTERVAL


def test_private_list_skipped_for_changelog_but_other_rules_still_apply(tmp_path):
    """更新日志不套本机私有清单，明文凭据那几条照旧生效。

    更新日志按惯例要写「适配了哪个门户」，校名绕不开；而它早已随公开 git 历史与历次
    发布包出去，私有清单里那条裸校名正则对它永久报警又永远修不掉。豁免只限这一层。
    """
    (tmp_path / "utils").mkdir()
    (tmp_path / "utils" / "local_sensitive.txt").write_text(
        "某某大学\n", encoding="utf-8"
    )
    body = '适配某某大学门户\npassword="example-secret-value"\n'
    changelog = Path("CHANGELOG.md")
    (tmp_path / changelog).write_text(body, encoding="utf-8")
    assert [rule for _, rule in scanner.scan(tmp_path, [changelog])] == ["疑似明文凭据"]

    # 同样的正文放进没有豁免的文件里，两条规则都要报出来。
    readme = Path("README.md")
    (tmp_path / readme).write_text(body, encoding="utf-8")
    rules = [rule for _, rule in scanner.scan(tmp_path, [readme])]
    assert rules == ["本地敏感标识 #1", "疑似明文凭据"]


def test_repo_scan_skips_tracked_file_deleted_from_worktree(tmp_path, monkeypatch, capsys):
    """round5 ops-platform-6：工作区已删（还没 git rm）的受控文件不该被 --repo 当成错误。

    `git ls-files --cached` 仍列着索引里的条目，scan_file 对缺文件返回
    「文件无法读取」，pre-commit 接着把正常提交误报成「疑似敏感内容」。
    """
    import subprocess
    import sys

    def git(*args: str) -> None:
        proc = subprocess.run(
            [
                "git",
                "-c", "user.name=test",
                "-c", "user.email=test@example.com",
                "-c", "commit.gpgsign=false",
                "-c", "core.autocrlf=false",
                *args,
            ],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        assert proc.returncode == 0, f"git {' '.join(args)} 失败: {proc.stderr}"

    git("init", "-q")
    tracked = Path("project/backend/campusnet/probe.py")
    (tmp_path / tracked).parent.mkdir(parents=True)
    (tmp_path / tracked).write_text("clean = 1\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-q", "-m", "base")
    (tmp_path / tracked).unlink()

    files = scanner.repository_files(tmp_path)
    assert tracked not in files, "工作区已删的受控文件不应留在 --repo 扫描清单里"

    monkeypatch.setattr(sys, "argv", ["check_distribution.py", "--repo", str(tmp_path)])
    assert scanner.main() == 0
    out = capsys.readouterr().out
    assert "文件无法读取" not in out

    # --root 模式里缺文件仍按错处理：目录扫描没有 git 索引可参考。
    root = tmp_path / "dist"
    root.mkdir()
    (root / "README.md").write_text("干净的发布说明\n", encoding="utf-8")
    assert scanner.scan_file(root, Path("gone.py")) == ["文件无法读取"]


def test_root_scan_rejects_missing_or_empty_directory(tmp_path, monkeypatch, capsys):
    """审查 P3-56：--root 指向不存在/空目录时不能静默 return 0 放过发布门禁。"""
    import sys

    missing = tmp_path / "does-not-exist"
    monkeypatch.setattr(sys, "argv", ["check_distribution.py", "--root", str(missing)])
    assert scanner.main() == 2
    assert "::error::" in capsys.readouterr().out

    empty = tmp_path / "empty-dist"
    empty.mkdir()
    monkeypatch.setattr(sys, "argv", ["check_distribution.py", "--root", str(empty)])
    assert scanner.main() == 2
    assert "::error::" in capsys.readouterr().out

    ok_dir = tmp_path / "dist"
    ok_dir.mkdir()
    (ok_dir / "README.md").write_text("干净的发布说明\n", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["check_distribution.py", "--root", str(ok_dir)])
    assert scanner.main() == 0
    assert "已检查 1 个拟分发文件" in capsys.readouterr().out
