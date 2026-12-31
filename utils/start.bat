@echo off
REM CampusNet - Windows start script (keep this file ASCII-only, CRLF newlines).
REM Backend serves on CAMPUSNET_API_PORT (default 2268); the web console is
REM served by the same port.
REM
REM Why ASCII: cmd.exe parses .bat byte by byte. UTF-8 Chinese bytes get read as
REM GBK pairs, the odd byte eats the newline, and the for/if blocks below break.
REM The console is switched to UTF-8 (chcp 65001) because PYTHONIOENCODING=utf-8
REM makes the service print UTF-8; a 936 console would render that as mojibake.

setlocal
cd /d "%~dp0.."

chcp 65001 >nul
REM Review ops-platform-7: quoted set - an install path containing & (or spaces)
REM would otherwise split the value at the & and start.bat fails to launch.
set "PYTHONIOENCODING=utf-8"

if not exist "%CD%\database\campusnet.db" (
  echo [init] first run, creating database...
)

REM Same probe order as install.bat: py launcher -> python -> python3, all 3.10+.
set "PYCMD="
for %%C in (py python python3) do (
  if not defined PYCMD (
    %%~C -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
    if not errorlevel 1 set "PYCMD=%%~C"
  )
)
if not defined PYCMD (
  echo.
  echo [FAILED] Python 3.10+ not found.
  echo   Install it from https://www.python.org/downloads/ and tick
  echo   "Add python.exe to PATH", then reopen this window.
  pause
  exit /b 1
)

REM Review ops-platform-2: prefer utils\run.py - it inserts project\backend into
REM sys.path itself, so the backend path never has to travel through an
REM environment variable (those split on ';', a valid character in a directory
REM name, which broke `-m campusnet` under e.g. a;b\repo).
REM Review ops-platform-4: do not hardcode --port 2268 here - serve defaults to
REM CAMPUSNET_API_PORT (2268 when unset), same as README and bootstart install.
if exist "%CD%\utils\run.py" goto :run_via_runpy
REM Legacy / incomplete copy without utils\run.py: change into project\backend
REM so `-m campusnet` imports the package from the current directory instead of
REM relying on PYTHONPATH (which gets split on ';').
set "PYTHONPATH=%CD%\project\backend"
cd /d "%CD%\project\backend"
%PYCMD% -m campusnet serve
set "RC=%ERRORLEVEL%"
cd /d "%~dp0.."
goto :after_serve
:run_via_runpy
%PYCMD% utils\run.py serve
set "RC=%ERRORLEVEL%"
:after_serve
REM Review ops-platform-7: save the exit code before pause (pause clears
REM errorlevel to 0) and return it - a failed start must not exit 0.
if not "%RC%"=="0" (
  echo.
  echo [FAILED] CampusNet did not start. Likely causes, most likely first:
  echo   1. Port 2268, or CAMPUSNET_API_PORT if you set it, is already in use -
  echo      usually CampusNet is already running. Just open
  echo      http://127.0.0.1:2268 in a browser, or your CAMPUSNET_API_PORT.
  echo      To run a second instance instead:
  echo        %PYCMD% utils\run.py serve --port 2288
  echo   2. Python older than 3.10 - upgrade it and retry.
  echo   3. If the error above mentions playwright or chromium, that dependency
  echo      is only needed for browser login mode:
  echo        %PYCMD% -m pip install -r utils\requirements.txt
  echo        %PYCMD% -m playwright install chromium
  echo      The core program needs no third-party packages at all.
  echo   Diagnostics: %PYCMD% utils\run.py doctor
  pause
  exit /b %RC%
)
exit /b %RC%
