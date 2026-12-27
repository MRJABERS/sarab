@echo off
rem Double-click to install Sarab (first time only) and open it in your browser.
cd /d "%~dp0"
if not exist .venv\Scripts\sarab.exe (
  echo Setting up Sarab. This takes a minute, only the first time...
  py -3 -m venv .venv || goto nopython
  .venv\Scripts\python -m pip install --quiet --disable-pip-version-check . || goto failed
)
.venv\Scripts\sarab web
goto end
:nopython
echo Python was not found. Install it from https://www.python.org/downloads/ and try again.
goto end
:failed
echo The setup failed. Check your internet connection and try again.
:end
pause
