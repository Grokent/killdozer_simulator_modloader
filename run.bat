@echo off
setlocal
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
if defined KDMOD_PYTHON goto run_python_env
where py >nul 2>nul
if errorlevel 1 goto try_python
py -3 "%ROOT%\kdmod.py" --root "%ROOT%" launch -- %*
exit /b %ERRORLEVEL%
:try_python
where python >nul 2>nul
if errorlevel 1 goto no_python
python "%ROOT%\kdmod.py" --root "%ROOT%" launch -- %*
exit /b %ERRORLEVEL%
:run_python_env
"%KDMOD_PYTHON%" "%ROOT%\kdmod.py" --root "%ROOT%" launch -- %*
exit /b %ERRORLEVEL%
:no_python
echo [kdmod] Python 3 not found. Install Python 3 and add it to PATH. 1>&2
exit /b 1
