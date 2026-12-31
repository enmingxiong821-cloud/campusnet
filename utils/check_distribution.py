"""检查拟分发源码、暂存区内容或实际发布目录中的敏感内容。

--repo 只扫描将进入发布包的源码；--root 扫描已收集的发布目录；--staged 读 git 索引
（暂存区）里的内容而非工作区（dev-process-4）；--history 逐提交扫描 git 历史新增行
（dev-process-2）。报告仅打印文件名和规则名，不把命中的凭据值写入 CI 日志。
"""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
from pathlib import Path

SENSITIVE_NAMES = {
    "config.json",
    ".env",
    ".campusnet_obf.key",
    ".coverage",
    "key.properties",
    "nul",
    # dev-process-3：本机私有敏感标识清单（真实校园内网地址、学校 SSID）只留本地，
    # 哪怕只写转义 IP 正则（`172\.26\.1\.1`）自匹配不到自己，按文件名也必须拦下。
    "local_sensitive.txt",
}
#: 入库红线目录（CONTRIBUTING / AGENTS 的清单与 .gitignore 同口径）。.gitignore 只能
#: 挡住普通 git add，git add -f 或 cp -r 会把它们带进分发树；扫描时按路径分量一律
#: 当作敏感文件名拦下，不再只靠文档自觉（dev-process-3）。
RESTRICTED_PATH_DIRS = frozenset({"_tmp", "交付文件", "协作记忆"})
SENSITIVE_SUFFIXES = (
    ".db",
    ".db-wal",
    ".db-shm",
    ".db-journal",
    ".key",
    ".pem",
    ".api-token",
    ".log",
    ".lock",
    ".bak",
    # dev-process-6：与 release.yml「校验包内无凭据」及 CONTRIBUTING 入库红线同口径。
    # .jks/.keystore 是签名密钥库本身，key.properties 里是它的口令（已在上面的
    # SENSITIVE_NAMES），*.apk/*.aab 是移动端构建产物——都不该出现在仓库或分发包里。
    ".jks",
    ".keystore",
    ".apk",
    ".aab",
)
#: storage.py restore_database 会把旧旁挂文件改名为 `{side}.old-{token}`（token 为
#: 随机 hex），token 长度不定，只能用后缀 + 正则认（storage-config-5）。
DB_SIDECAR_OLD = re.compile(r"\.db-(?:wal|shm|journal)\.old-[0-9a-z]+$")
#: storage-config-4：浏览器登录失败截图命名 `{tag}-fail-YYYYmmdd-HHMMSS.png`
#: （logging_setup._SCREENSHOT_GLOB = "*-fail-*.png"，页面可能含账号信息），落点是
#: database/logs/。SENSITIVE_SUFFIXES 只按字面 endswith 匹配，通配形态 `*-fail-*.png`
#: 用正则单列，与 CI 门禁的 `-fail-.*\.png$` 同口径。
FAIL_SCREENSHOT = re.compile(r"-fail-.*\.png$", re.IGNORECASE)
#: .gitignore 声明「只能留本地」的敏感路径（dev-process-1）：
#: - database/tls/：serve --tls 生成的自签证书与私钥（含 key.pem）；
#: - doc/网络详情-*.md：本机排查快照，含真实 MAC、校园内网地址/网关、门户地址与 SSID。
#: .gitignore 只挡普通 git add，git add -f 之后必须由扫描器按敏感路径拦下。
SENSITIVE_TLS_DIR = ("database", "tls")
SNAPSHOT_DOC_PREFIX = "网络详情-"
SNAPSHOT_DOC_DIR = "doc"
#: 依赖锁文件必须入库（.gitignore 那边也是这个口径，所以只忽略 database/*.lock
#: 而不是 *.lock），可它们的名字又都落在 `.lock` 后缀上。内容是包管理器从公开
#: 仓库生成的包名、版本与哈希，写不进本机的凭据，所以按名字豁免。
DEPENDENCY_LOCKFILES = {
    "pubspec.lock",
    "uv.lock",
    "poetry.lock",
    "pipfile.lock",
    "cargo.lock",
    "gemfile.lock",
    "composer.lock",
}
ACCOUNT_NUMBER = re.compile(r"(?<!\d)20\d{8}(?!\d)")
PHONE_NUMBER = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")

#: 本机私有标识清单（不入库）。真实校园内网地址、学校特有的 SSID 之类不该
#: 写进公开仓库，但检查规则又要能覆盖它们，所以改成从这份本地文件里读。
LOCAL_IDENTIFIERS_FILE = "utils/local_sensitive.txt"


def load_local_patterns(root: Path) -> list[re.Pattern[str]]:
    """读本地敏感标识清单，一行一条正则；文件不存在就返回空列表。"""
    path = root / LOCAL_IDENTIFIERS_FILE
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    patterns: list[re.Pattern[str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            patterns.append(re.compile(line))
        except re.error:
            continue
    return patterns
QUOTED_CREDENTIAL = re.compile(
    r"(?i)(?<![a-z0-9_])(?:password|passwd|pwd|api_?key|secret|token)"
    r"\s*[:=]\s*(['\"])([^'\"\r\n]{7,})\1"
)
ENV_CREDENTIAL = re.compile(
    r"(?m)(?<![a-z0-9_])(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY)"
    r"\s*=\s*([A-Za-z0-9_-]{6,})(?![A-Za-z0-9_-])"
)
CHINESE_CREDENTIAL = re.compile(
    r"(?:密码|口令|令牌)\s*[:：=]\s*(['\"])([^'\"\r\n]{6,})\1"
)
#: 本机绝对用户目录（Windows：C:\Users\<真实用户名>\… / C:/Users/…；
#: macOS/Linux：/Users/<name>、/home/<name>）。占位写法（<user>、
#: %USERPROFILE%、$env:USERPROFILE、{user}、xxx、user、name、campusnet）不算。
#: 2026-12-25 复核发现 doc/自测指南.md（随发布包分发）与 audit/* 里留着开发机用户名；
#: 审查 P3-54：原规则只认 Windows 盘符，mac/Linux 开发机写进文档的家目录路径全漏报。
LOCAL_USER_PATH = re.compile(
    r"(?i:[a-z]:[\\/]+Users[\\/]+(?!<|\$|%|\{|xxx\b|user\b|username\b|name\b|yourname\b)[A-Za-z0-9._\-\u4e00-\u9fff]{2,})"
    # Unix 分支大小写敏感：macOS 是 /Users/、Linux 是 /home/；不区分大小写会把
    # 键盘按键写法「/Home/End」这类正常文本误报成本机路径。
    r"|(?<![\w.])/(?:Users|home)/(?!<|\$|%|\{|xxx\b|user\b|username\b|name\b|yourname\b|campusnet\b|example\b)[A-Za-z0-9._\-\u4e00-\u9fff]{2,}"
)


#: 宿主机标识形态（dev-process-3/4）：Windows 本机账号 SID 与门户 XML 回传的
#: <UserId> 域账号形态（主机名 + 反斜杠 + user，闭合标签收尾）。只写通用形态，
#: 不嵌入任何真实主机名/SID 字面量；审查报告明细与审计产物里都出现过它们被
#: 原样带进入库文件。
HOST_IDENTIFIER = re.compile(
    r"S-1-5-21-[0-9-]{6,}|<UserId>[^<\r\n]*\\user</UserId>"
)


#: 会进发布包的顶层文件，逐条对应 .github/workflows/release.yml 的收集步骤。
#: 漏掉一个「确实会发出去」的文件，等于给它开一个绕过敏感串检查的后门——
#: 原来这里只有 README/LICENSE/database 两条，install.sh、packaging/、
#: CHANGELOG.md 这些全都不在扫描范围内。
DISTRIBUTION_TOP = {
    "README.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "LICENSE",
    "install.bat",
    "install.sh",
    "install.ps1",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.tailscale.yml",
    ".dockerignore",
    "database/schema.sql",
    "database/config.example.yml",
}

#: 整目录随包发的顶层目录。
#: dev-process-4：plugins/ 自 release.yml 的收集清单起随源码 zip 发——README 让用户
#: 看 plugins/README.md、启用 notify_echo 再 plugin run。进包就必须进扫描面，否则
#: 插件脚本会绕过凭据与敏感内容检查。
DISTRIBUTION_DIRS = frozenset({"packaging", "plugins"})

#: doc/ 下截图、自测指南与研究底稿会随包发（release.yml 逐一 cp 进 dist）；
#: 工作状态存档、实施方案这类内部文档留在仓库里，把它们拉进扫描范围只是白扫。
#: 审查 P3-62：研究底稿早就随包发，却不在 --repo 扫描面内，PR 阶段看不到它。
DISTRIBUTION_DOC = frozenset(
    {"doc/自测指南.md", "doc/深度研究-隐身反检测与门户协议.md"}
)

#: 这几份不套本机私有清单（utils/local_sensitive.txt），其余规则照旧生效。
#: 更新日志按惯例要写「适配了哪个门户」，校名是它绕不开的正文，而且早已随公开
#: git 历史与历次发布包公开——清单里那条裸校名正则对它永久报警、又永远修不掉。
#: 一条修不掉的告警最后只会被绕过，比不检查更糟。明文凭据、学号、手机号在这
#: 份文件上仍然照查。
LOCAL_PATTERN_EXEMPT = frozenset({"CHANGELOG.md"})


def _is_sensitive_path(relative: Path) -> bool:
    """dev-process-1：.gitignore 声明只留本地的敏感路径（git add -f 能绕过忽略）。"""
    parts = relative.parts
    if len(parts) >= 2 and parts[:2] == SENSITIVE_TLS_DIR:
        return True
    # storage-config-4：过期浏览器失败截图（*-fail-*.png）含门户页面/账号信息，
    # 不限于 database/logs/，按命名通配拦下（与 .gitignore 的 *-fail-*.png 同口径）。
    if FAIL_SCREENSHOT.search(relative.name):
        return True
    return (
        len(parts) == 2
        and parts[0] == SNAPSHOT_DOC_DIR
        and parts[1].startswith(SNAPSHOT_DOC_PREFIX)
        and parts[1].endswith(".md")
    )


def is_distribution_source(relative: Path) -> bool:
    parts = relative.parts
    if not parts:
        return False
    # dev-process-1：git add -f 强制加入的敏感路径（database/tls/、doc/网络详情-*.md）
    # 与 nul 也要进 --repo 扫描面，否则 is_distribution_source=False 会让它们绕过
    # scan_file 的敏感文件名规则（扫描时按敏感路径/文件名拦下）。
    if _is_sensitive_path(relative) or relative.name.lower() in SENSITIVE_NAMES:
        return True
    if parts[0] == "project":
        return not (parts[:2] == ("project", "backend") and "tests" in parts)
    if parts[0] == "utils":
        # _tmp / tmp 是抓包与验证工作区，release.yml 打包前会把它们删掉（那边写着
        # 原因：里面是从门户抓下来的第三方 JS 与明文账号口令，cp -r 不受 .gitignore
        # 约束）。它们既然不进包，就不该拿敏感串规则去卡本地抓包产物。
        # dev-process-1：utils/mock_portal.py 随源码 zip 发（release.yml 的
        # `cp -r project utils plugins …` 把整个 utils 收进包，rm 清单里没有它），
        # 必须留在 --repo 扫描面内。它的固定夹具口令由 scan() 的 fixture=True 只
        # 豁免明文凭据规则，学号 / 手机号 / 本机路径 / 本地标识照查。
        if "_tmp" in parts or "tmp" in parts:
            return False
        return True
    if parts[0] in DISTRIBUTION_DIRS:
        return True
    posix = relative.as_posix()
    return (
        posix in DISTRIBUTION_TOP
        or posix in DISTRIBUTION_DOC
        or parts[:2] == ("doc", "images")
    )


def repository_files(root: Path) -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=root,
        check=True,
        capture_output=True,
    )
    # ops-platform-6：`--cached` 列的是索引里的条目——工作区已删除但还没 git rm 的
    # 受控文件仍在列表里，scan_file 会把它当成「文件无法读取」命中，pre-commit 接着
    # 把正常提交误报成「疑似敏感内容」。把 `--deleted` 的条目剔掉（它们已不在工作区，
    # 不在本次提交内容里）；--root 模式里缺文件仍按错处理。
    deleted = subprocess.run(
        ["git", "ls-files", "--deleted", "-z"],
        cwd=root,
        check=True,
        capture_output=True,
    )
    gone = {raw for raw in deleted.stdout.split(b"\0") if raw}
    return [
        Path(raw.decode("utf-8", errors="surrogateescape"))
        for raw in result.stdout.split(b"\0")
        if raw and raw not in gone
    ]


def _name_rules(relative: Path) -> list[str]:
    """按文件名/路径判定的敏感文件规则（不读内容）。"""
    name = relative.name.lower()
    if name in SENSITIVE_NAMES or any(
        part in RESTRICTED_PATH_DIRS for part in relative.parts
    ):
        return ["敏感文件名"]
    if _is_sensitive_path(relative):
        return ["敏感文件名"]
    if name not in DEPENDENCY_LOCKFILES and (
        name.endswith(SENSITIVE_SUFFIXES) or DB_SIDECAR_OLD.search(name)
    ):
        return ["敏感文件名"]
    return []


def _content_rules(
    text: str,
    *,
    fixture: bool = False,
    local: list[re.Pattern[str]] | None = None,
) -> list[str]:
    rules = []
    if ACCOUNT_NUMBER.search(text):
        rules.append("疑似学号")
    if PHONE_NUMBER.search(text):
        rules.append("疑似手机号")
    if LOCAL_USER_PATH.search(text):
        rules.append("疑似本机用户路径")
    if HOST_IDENTIFIER.search(text):
        rules.append("疑似本机 SID/主机名标识")
    for index, pattern in enumerate(local or [], start=1):
        # 只报编号不报内容：清单里的值本身就是敏感的，不能进 CI 日志。
        if pattern.search(text):
            rules.append(f"本地敏感标识 #{index}")
    if not fixture and (
        QUOTED_CREDENTIAL.search(text)
        or ENV_CREDENTIAL.search(text)
        or CHINESE_CREDENTIAL.search(text)
    ):
        rules.append("疑似明文凭据")
    return rules


def scan_text(
    relative: Path,
    text: str | None,
    *,
    fixture: bool = False,
    local: list[re.Pattern[str]] | None = None,
) -> list[str]:
    """对给定文本跑同一套规则；text=None 表示内容读不到。"""
    name_rules = _name_rules(relative)
    if name_rules:
        return name_rules
    if text is None:
        return ["文件无法读取"]
    return _content_rules(text, fixture=fixture, local=local)


def scan_file(
    root: Path,
    relative: Path,
    *,
    fixture: bool = False,
    local: list[re.Pattern[str]] | None = None,
) -> list[str]:
    name_rules = _name_rules(relative)
    if name_rules:
        return name_rules
    path = root / relative
    if not path.is_file():
        return ["文件无法读取"]
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ["文件无法读取"]
    return _content_rules(text, fixture=fixture, local=local)


def _scan_entries(
    root: Path,
    files: list[Path],
    reader,  # noqa: ANN001 - 可调用对象：relative -> str | None
) -> list[tuple[Path, str]]:
    findings = []
    patterns = load_local_patterns(root)
    for relative in files:
        posix = relative.as_posix()
        # mock 门户使用固定夹具口令；豁免这一文件的口令匹配，不豁免真实号码。
        fixture = posix == "utils/mock_portal.py"
        local = None if posix in LOCAL_PATTERN_EXEMPT else patterns
        for rule in scan_text(relative, reader(relative), fixture=fixture, local=local):
            findings.append((relative, rule))
    return findings


def scan(root: Path, files: list[Path]) -> list[tuple[Path, str]]:
    return _scan_entries(root, files, lambda relative: _read_worktree(root, relative))


def _read_worktree(root: Path, relative: Path) -> str | None:
    path = root / relative
    if not path.is_file():
        return None
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def staged_files(root: Path) -> list[Path]:
    """dev-process-4：暂存区（index）里将被本次提交带走的路径。"""
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
        cwd=root,
        check=True,
        capture_output=True,
    )
    return [
        Path(raw.decode("utf-8", errors="surrogateescape"))
        for raw in result.stdout.split(b"\0")
        if raw
    ]


def _read_staged(root: Path, relative: Path) -> str | None:
    """读 index 里的内容（不是工作区文件）：git cat-file -p :path。"""
    proc = subprocess.run(
        ["git", "cat-file", "-p", f":{relative.as_posix()}"],
        cwd=root,
        capture_output=True,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", errors="replace")


def scan_staged(root: Path, files: list[Path]) -> list[tuple[Path, str]]:
    return _scan_entries(root, files, lambda relative: _read_staged(root, relative))


def _decode_diff_path(value: str) -> str:
    if value.startswith("b/"):
        value = value[2:]
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        try:
            decoded = ast.literal_eval(value)
            if isinstance(decoded, str):
                return decoded
        except (ValueError, SyntaxError):
            pass
    return value


def history_added_lines(root: Path, revision_range: str) -> list[tuple[Path, str]]:
    """dev-process-2：逐提交取 `git log -p` 的 `+` 行（含后来被删掉的行）。

    只返回「新增行原文」：每行仍单独过内容正则，不做跨行拼接，避免把不相关行拼成
    假命中。hunk 内的 `+++ ...` 是普通内容行，只有 diff 头部阶段（见到第一个 `@@`
    之前）的 `+++ ` 才按文件路径解析。
    """
    args = ["log", "-p", "--format=", "--no-color", "--no-ext-diff"]
    if revision_range == "--all":
        args.append("--all")
    else:
        args.append(revision_range)
    args += ["--", ".", ":!audit/test_audit_verify.py"]
    proc = subprocess.run(
        ["git", "-c", "core.quotepath=false", *args],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    entries: list[tuple[Path, str]] = []
    current: str | None = None
    in_hunk = False
    for line in proc.stdout.splitlines():
        if line.startswith("diff --git "):
            current = None
            in_hunk = False
            continue
        if not in_hunk:
            if line.startswith("+++ "):
                value = line[4:]
                current = None if value == "/dev/null" else _decode_diff_path(value)
            elif line.startswith("@@"):
                in_hunk = True
            continue
        if line.startswith("+") and current is not None:
            entries.append((Path(current), line[1:]))
    return entries


def _history_line_rules(text: str, *, fixture: bool) -> list[str]:
    """历史新增行的内容规则：学号 / 手机号 / 本机用户路径 / 主机标识 / 明文凭据。

    mock_portal 照旧豁免明文凭据；本机私有清单（utils/local_sensitive.txt）在 CI
    上没有文件、不接进逐提交扫描。dev-process-2：本机用户路径先加后删同样会永久
    留在公开历史里，必须与当前树 _content_rules 同口径（HOST_IDENTIFIER 一并补上，
    与 ci.yml 的主机标识步骤一致）。
    """
    rules = []
    if ACCOUNT_NUMBER.search(text):
        rules.append("疑似学号")
    if PHONE_NUMBER.search(text):
        rules.append("疑似手机号")
    if LOCAL_USER_PATH.search(text):
        rules.append("疑似本机用户路径")
    if HOST_IDENTIFIER.search(text):
        rules.append("疑似本机 SID/主机名标识")
    if not fixture and (
        QUOTED_CREDENTIAL.search(text)
        or ENV_CREDENTIAL.search(text)
        or CHINESE_CREDENTIAL.search(text)
    ):
        rules.append("疑似明文凭据")
    return rules


def scan_history(root: Path, revision_range: str) -> list[tuple[Path, str]]:
    findings: list[tuple[Path, str]] = []
    seen: set[tuple[str, str]] = set()
    for relative, text in history_added_lines(root, revision_range):
        if not is_distribution_source(relative):
            continue
        posix = relative.as_posix()
        if posix == "audit/test_audit_verify.py":
            continue
        fixture = posix == "utils/mock_portal.py"
        for rule in _history_line_rules(text, fixture=fixture):
            key = (posix, rule)
            if key in seen:
                continue
            seen.add(key)
            findings.append((relative, rule))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--repo", type=Path, help="检查当前仓库中拟分发的文件")
    source.add_argument("--root", type=Path, help="检查已收集的分发目录")
    source.add_argument(
        "--staged",
        nargs="?",
        const=".",
        type=Path,
        metavar="REPO",
        help="检查 git 暂存区（index）内容而非工作区（默认当前目录）",
    )
    source.add_argument(
        "--history",
        nargs="?",
        const="--all",
        metavar="RANGE",
        help="逐提交扫描 git 历史新增行（默认全历史；可传 base..HEAD）",
    )
    args = parser.parse_args()
    if args.history is not None:
        root = Path.cwd().resolve()
        findings = scan_history(root, args.history)
        for relative, rule in findings:
            print(f"::error file={relative.as_posix()}::{rule}")
        if findings:
            print(
                f"历史新增行发现 {len(findings)} 项疑似敏感内容；仅报告位置，不打印原文"
            )
            return 1
        print("历史新增行未命中已配置规则")
        return 0
    if args.staged is not None:
        root = args.staged.resolve()
        # dev-process-1：名字/路径规则先于分发面过滤生效——交付文件/、_tmp/、
        # database/*.db 这类红线文件不在 is_distribution_source 里，但 _name_rules
        # 会以「敏感文件名」拦下；只按分发面过滤会把 git add -f 的它们当成 0 个
        # 文件放行，提交直接落进公开历史。
        files = [
            item
            for item in staged_files(root)
            if is_distribution_source(item) or _name_rules(item)
        ]
        findings = scan_staged(root, files)
    elif args.repo:
        root = args.repo.resolve()
        files = [
            item
            for item in repository_files(root)
            if is_distribution_source(item) or _name_rules(item)
        ]
        findings = scan(root, files)
    else:
        root = args.root.resolve()
        # 审查 P3-56：release.yml 用 --root 当「包内无凭据」门禁。路径拼错或
        # 收集步骤产出空目录时 rglob 返回空迭代器，旧代码照样打印「已检查 0 个
        # 文件」并 return 0——门禁静默绿灯，空包/错包当成通过。
        if not root.is_dir():
            print(f"::error::分发目录不存在或不是目录: {root}")
            return 2
        files = [item.relative_to(root) for item in root.rglob("*") if item.is_file()]
        if not files:
            print(f"::error::分发目录里没有可扫描的文件: {root}")
            return 2
        findings = scan(root, files)
    for relative, rule in findings:
        print(f"::error file={relative.as_posix()}::{rule}")
    if findings:
        print(f"发现 {len(findings)} 项疑似敏感内容；仅报告位置，不打印原文")
        return 1
    print(f"已检查 {len(files)} 个拟分发文件，未命中已配置规则")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
