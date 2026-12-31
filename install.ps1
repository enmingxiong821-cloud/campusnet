# 校园网自连 · 一行命令安装（Windows）
# 用法（在 PowerShell 里粘贴这一行）：
#   iwr -useb https://raw.githubusercontent.com/enmingxiong821-cloud/campusnet/main/install.ps1 | iex
#
# 也可以下载后双击运行；支持 -DryRun（只打印将要做什么，不实际执行）。
# 设计原则：幂等（重复运行安全）、断点续跑（已有安装目录走升级分支）、
# 密码不进命令行、全程中文输出、出错时告诉你下一步该干什么。

[CmdletBinding()]
param(
    [string]$InstallDir = "",
    [switch]$DryRun,
    [string]$Branch = "main"
)

$ErrorActionPreference = "Stop"
$Repo = "https://github.com/enmingxiong821-cloud/campusnet.git"
# 没有 git 时的兜底走分支归档。raw.githubusercontent.com 只发单个文件，
# 拿 "$RawBase/$Branch" 去请求等于要仓库根目录下一个叫 main 的文件——404。
$ZipBase = "https://github.com/enmingxiong821-cloud/campusnet/archive/refs/heads"

function Say($msg) { Write-Host $msg }
function Die($msg) {
    Write-Host "[错误] $msg" -ForegroundColor Red
    Write-Host "        手动兜底：先装 Python 3.10+，再从 $Repo 下载仓库，解压后双击 install.bat。"
    exit 1
}

# ---- 0. 目标目录 ----
# 审查 ops-platform-4：%LOCALAPPDATA%\campusnet 与单文件版的数据目录
# data_home()（paths.py）是同一个路径——跑过单文件 exe 后里面已有 database\，
# git clone 进非空目录会直接失败。源码安装默认改到 campusnet-src；只有旧目录里
# 已经装着源码版（有 utils\run.py）时才继续沿用旧目录，走升级分支不迁移用户数据。
$LegacyDir = Join-Path $env:LOCALAPPDATA "campusnet"
if (-not $InstallDir) {
    if (Test-Path (Join-Path $LegacyDir "utils\run.py")) {
        $InstallDir = $LegacyDir
    } else {
        $InstallDir = Join-Path $env:LOCALAPPDATA "campusnet-src"
        if (Test-Path $LegacyDir) {
            Say "[信息] 检测到已有数据目录 $LegacyDir（可能是单文件版留下的），源码安装改用独立目录 $InstallDir"
        }
    }
}
if ($DryRun) {
    Say "[预演] 目标安装目录：$InstallDir"
}

# ---- 1. 找 Python ----
# 审查 ops-platform-7：和 install.sh 一样逐个候选探测并验版本，取第一个 >= 3.10
# 且能跑起来的。原来只要第一个候选（如 py 指向旧版、或 python 是 Microsoft Store
# 占位）存在就定死，后面明明有 python3 3.12 也不用，直接 Die。
$Py = $null
$verOut = ""
$seen = $false
# 审查 ops-platform-2：Windows PowerShell 5.1 下，原生命令往 stderr 写东西且被重定向时
# （2>$null / 2>&1）会产生 NativeCommandError，配合全局 $ErrorActionPreference = "Stop"
# 直接抛终止性异常、把整个脚本打断——Microsoft Store 占位的 python、没装解释器的 py
# （py --version 写 stderr、退出码 103）正是这样，后面的 python3 永远轮不到。
# 候选探测循环里把 EAP 降到 Continue 并用 try/catch 兜住：探测失败只当成「这个候选不行」，
# 继续试后面的候选；循环结束后恢复 Stop。
$ErrorActionPreference = "Continue"
foreach ($candidate in @("py", "python", "python3")) {
    $found = Get-Command $candidate -ErrorAction SilentlyContinue
    if (-not $found) { continue }
    $seen = $true
    $out = $null
    $code = 1
    try {
        $out = & $candidate --version 2>&1
        $code = $LASTEXITCODE
    } catch {
        $code = 1
        $out = $_.Exception.Message
    }
    if ($code -ne 0) { $verOut = ((@($out) -join " ")).Trim(); continue }
    $text = ((@($out) -join " ")).Trim()
    if ($text -match "Python (\d+)\.(\d+)") {
        if ([int]$Matches[1] -gt 3 -or ([int]$Matches[1] -eq 3 -and [int]$Matches[2] -ge 10)) {
            $Py = $candidate
            $verOut = $text
            break
        }
    }
    $verOut = $text
}
$ErrorActionPreference = "Stop"
if (-not $Py) {
    if (-not $seen) {
        Die "没找到 Python。请先安装 Python 3.10 或更高版本：https://www.python.org/downloads/（勾选 Add python.exe to PATH）"
    }
    Die "没找到 Python 3.10+（已探测 py / python / python3，最后一个输出：$verOut）"
}
Say "[OK]  Python：$verOut"

# ---- 2. 取仓库（已有则升级）----
function Merge-Tree([string]$Source, [string]$Destination) {
    # 把 $Source 下的内容递归合并进 $Destination：同名文件覆盖，其余文件保留
    # （单文件版留下的 database\ 不会被删，也不会被套成 database\database）。
    if (-not (Test-Path -LiteralPath $Destination)) {
        New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    }
    Get-ChildItem -LiteralPath $Source -Force | ForEach-Object {
        $target = Join-Path $Destination $_.Name
        if ($_.PSIsContainer) {
            Merge-Tree $_.FullName $target
        } else {
            Copy-Item -LiteralPath $_.FullName -Destination $target -Force
        }
    }
}
function Test-DirNonEmpty([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $items = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue)
    return ($items.Count -gt 0)
}
$RunPy = Join-Path $InstallDir "utils\run.py"
if (Test-Path $RunPy) {
    Say "[信息] 已存在安装目录 $InstallDir，走升级分支"
    if (Test-Path (Join-Path $InstallDir ".git")) {
        if ($DryRun) {
            Say "[预演] 会执行：git -C $InstallDir pull --ff-only"
        } else {
            git -C $InstallDir pull --ff-only
            if ($LASTEXITCODE -ne 0) { Die "git pull 失败，请手动处理 $InstallDir" }
            Say "[OK]  已升级到最新"
        }
    } else {
        Say "[信息] 目录存在但非 git 仓库，跳过升级，直接复用现有文件"
    }
} else {
    $DirNonEmpty = Test-DirNonEmpty $InstallDir
    if ($DryRun) {
        if ($DirNonEmpty) {
            Say "[信息] 检测到已有非空目录 $InstallDir（可能是单文件版数据目录），安装时会保留其中已有文件并合入仓库内容"
            Say "[预演] 会先 git clone --depth 1 --branch $Branch $Repo 到临时目录，再合并进 $InstallDir"
        } else {
            Say "[预演] 会执行：git clone --depth 1 --branch $Branch $Repo $InstallDir"
        }
    } else {
        $git = Get-Command git -ErrorAction SilentlyContinue
        if ($git) {
            if ($DirNonEmpty) {
                # 目录非空且没有 utils\run.py：直接 git clone 会报
                # "destination path already exists and is not an empty directory"。
                # 先克隆到临时目录再合并，保留已有的单文件版数据（database\ 等）。
                Say "[信息] 目录 $InstallDir 已存在且非空，先克隆到临时目录再合并（保留已有文件）……"
                $TmpClone = Join-Path ([System.IO.Path]::GetTempPath()) ("campusnet-clone-" + [guid]::NewGuid().ToString("N"))
                try {
                    git clone --depth 1 --branch $Branch $Repo $TmpClone
                    if ($LASTEXITCODE -ne 0) { Die "git clone 失败，检查网络或直接下载仓库 zip" }
                    Merge-Tree $TmpClone $InstallDir
                } finally {
                    if (Test-Path -LiteralPath $TmpClone) {
                        Remove-Item -LiteralPath $TmpClone -Recurse -Force -ErrorAction SilentlyContinue
                    }
                }
                Say "[OK]  源码已合并到 $InstallDir（原有数据文件已保留）"
            } else {
                Say "[信息] 正在 git clone --depth 1（约几 MB）……"
                git clone --depth 1 --branch $Branch $Repo $InstallDir
                if ($LASTEXITCODE -ne 0) { Die "git clone 失败，检查网络或直接下载仓库 zip" }
            }
        } else {
            # 没有 git：下载 zip 兜底。main 分支 zip 没有随附校验和，
            # 完整性靠 HTTPS 传输本身；Release 分发包才有 sha256。
            Say "[信息] 没找到 git，改用 zip 下载……"
            $Zip = Join-Path $env:TEMP "campusnet-$Branch.zip"
            Invoke-WebRequest -Uri "$ZipBase/${Branch}.zip" -OutFile $Zip
            $TmpExtract = Join-Path ([System.IO.Path]::GetTempPath()) ("campusnet-zip-" + [guid]::NewGuid().ToString("N"))
            try {
                Expand-Archive -Path $Zip -DestinationPath $TmpExtract -Force
                $inner = Get-ChildItem -LiteralPath $TmpExtract -Directory | Where-Object { $_.Name -like "campusnet-*" } | Select-Object -First 1
                if ($inner) {
                    Merge-Tree $inner.FullName $InstallDir
                } else {
                    Merge-Tree $TmpExtract $InstallDir
                }
            } finally {
                if (Test-Path -LiteralPath $TmpExtract) {
                    Remove-Item -LiteralPath $TmpExtract -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
            Remove-Item $Zip -Force -ErrorAction SilentlyContinue
            Say "[OK]  已解压到 $InstallDir"
        }
    }
}

# ---- 3. 委托给 setup（它做：快捷方式 + 浏览器依赖检查 + 自检 + 下一步指引）----
if ($DryRun) {
    Say "[预演] 会执行：& $Py `"$RunPy`" setup"
    # 审查 ops-platform-12：预演时什么都没做，不能再打印「[完成]…桌面已生成快捷方式」。
    Say "[预演] 以上步骤未实际执行；去掉 -DryRun 再运行才会真正安装并生成快捷方式。"
} else {
    Say "[信息] 正在运行一键配置……"
    & $Py $RunPy setup
    $code = $LASTEXITCODE
    if ($code -ne 0) { Die "一键配置返回退出码 $code，请阅读上面的输出" }
    # 审查 ops-platform-3：setup 对快捷方式失败只记非阻塞提示、退出码仍是 0，
    # 这里不能再无条件宣称快捷方式已生成；快捷方式是否生成以上方第 2 步输出为准。
    Say "[完成] 安装流程结束。快捷方式是否已生成以上方第 2 步输出为准；"
    Say "        下一步建议：注册开机自启（菜单里有），并添加你的校园网账号。"
}
