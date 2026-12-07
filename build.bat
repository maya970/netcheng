@echo off
setlocal
cd /d "%~dp0"
set "GCC="
for /d %%D in ("%LOCALAPPDATA%\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT*") do (
  if exist "%%D\mingw64\bin\gcc.exe" set "GCC=%%D\mingw64\bin\gcc.exe"
)
if not defined GCC if exist "C:\mingw64\bin\gcc.exe" set "GCC=C:\mingw64\bin\gcc.exe"
if not defined GCC (
  where gcc >nul 2>&1 && set "GCC=gcc"
)
if not defined GCC (
  echo gcc was not found. Install WinLibs first.
  exit /b 1
)
for %%I in ("%GCC%") do set "BIN=%%~dpI"
set "WINDRES=%BIN%windres.exe"
"%WINDRES%" -O coff -i src\app.rc -o src\app.o
if errorlevel 1 exit /b 1
"%GCC%" -std=c11 -O2 -s -municode -mwindows -static -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0601 -finput-charset=UTF-8 -Isrc -o netcheng.exe src\main.c src\util.c src\proc.c src\svc.c src\clean.c src\risk.c src\av.c src\force.c src\ui.c src\app.o -lcomctl32 -lpsapi -liphlpapi -ladvapi32 -lshell32 -luser32 -lgdi32 -lole32 -luuid -lshlwapi -luxtheme -lws2_32 -lwintrust -lcrypt32 -lrstrtmgr
if errorlevel 1 exit /b 1
echo Built netcheng.exe
exit /b 0
