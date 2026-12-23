@echo off
rem The same launcher for PowerShell and cmd, which cannot run the shell script beside it.
setlocal
rem Windows looks in the current folder first, and that is the repository being audited: a
rem python.exe in it must never run.
set "NoDefaultCurrentDirectoryInExePath=1"
for %%P in ("python" "py -3" "python3") do (
    %%~P -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>nul && (
        set "devops_audit_python=%%~P"
        goto run
    )
)
echo Error: devops-audit needs Python 3.11 or newer, and none was found. 1>&2
exit /b 2
:run
%devops_audit_python% -B -E -s "%~dp0..\agent.py" %*
exit /b %errorlevel%
