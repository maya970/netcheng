@echo off
cd /d "%~dp0"
if not exist "%~dp0netcheng.exe" (
  echo netcheng.exe was not found. Run build.bat first.
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~dp0netcheng.exe' -Verb RunAs"
