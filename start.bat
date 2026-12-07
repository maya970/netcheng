@echo off
cd /d "%~dp0"
if not exist "%~dp0netcheng.exe" (
  echo netcheng.exe was not found. Run build.bat first.
  pause
  exit /b 1
)
start "" "%~dp0netcheng.exe"
