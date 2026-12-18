@echo off
rem Fumbo double-click launcher for Windows. Starts the server if
rem needed and opens the UI. Scope defaults to localhost labs;
rem edit FUMBO_SCOPE to your target before hunting real sites.
set FUMBO_SCOPE=127.0.0.1
set FUMBO_BIN=%~dp0fumbo.exe
if not exist "%FUMBO_BIN%" set FUMBO_BIN=fumbo.exe
start "Fumbo server" /min "%FUMBO_BIN%" serve --scope %FUMBO_SCOPE%
timeout /t 2 /nobreak >nul
start http://127.0.0.1:8090
