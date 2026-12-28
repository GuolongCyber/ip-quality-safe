@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "PY_OPT="
set "PY_EXE=%~dp0runtime\python.exe"
if exist "%PY_EXE%" goto run
set "PY_OPT=-3"
set "PY_EXE=%SystemRoot%\py.exe"
if exist "%PY_EXE%" goto run
set "PY_EXE=%LOCALAPPDATA%\Programs\Python\Launcher\py.exe"
if exist "%PY_EXE%" goto run
set "PY_EXE=%LOCALAPPDATA%\Microsoft\WindowsApps\py.exe"
if exist "%PY_EXE%" goto run
echo Python launcher not found. Extract the entire Windows portable ZIP first.
if "%~1"=="" pause
exit /b 3
:run
if "%~1"=="" goto menu
"%PY_EXE%" %PY_OPT% -I -S -B -X utf8 "%~dp0ip-safe.py" %*
exit /b %errorlevel%
:menu
pushd "%~dp0" || exit /b 2
"%PY_EXE%" %PY_OPT% -I -S -B -X utf8 "%~dp0ip-safe.py" --menu
set "RC=%errorlevel%"
popd
pause
exit /b %RC%
