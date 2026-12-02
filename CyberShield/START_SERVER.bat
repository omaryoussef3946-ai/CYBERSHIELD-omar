@echo off
title CyberShield - Security Platform
color 0A
cls

echo.
echo  =========================================================
echo   ____      _               ____  _     _      _     _
echo  / ___|   _| |__   ___ _ __/ ___|| |__ (_) ___| | __| |
echo | |  | | | | '_ \ / _ \ '__\___ \| '_ \| |/ _ \ |/ _` |
echo | |__| |_| | |_) |  __/ |   ___) | | | | |  __/ | (_| |
echo  \____\__, |_.__/ \___|_|  |____/|_| |_|_|\___|_|\__,_|
echo        |___/
echo  =========================================================
echo.
echo   [*] Starting CyberShield Security Platform...
echo   [*] Server will be available at: http://localhost:8080
echo.
echo  =========================================================
echo   DEMO CREDENTIALS:
echo   Admin   : admin@cybershield.local / CyberShield@2026!
echo   Analyst : analyst@cybershield.local / CyberShield@2026!
echo  =========================================================
echo.

cd /d "%~dp0backend"

if not exist "cybershield_server.exe" (
    echo  [ERROR] cybershield_server.exe not found!
    echo  [INFO]  Run BUILD.bat first to compile the server.
    echo.
    pause
    exit /b 1
)

if exist "C:\Users\DANTECH\pgsql-root\pgsql\bin\pg_ctl.exe" (
    "C:\Users\DANTECH\pgsql-root\pgsql\bin\pg_isready.exe" -h localhost -p 5432 >nul 2>&1
    if errorlevel 1 (
        echo  [*] Starting local PostgreSQL 17 cluster...
        "C:\Users\DANTECH\pgsql-root\pgsql\bin\pg_ctl.exe" -D "C:\Users\DANTECH\pgdata" -l "C:\Users\DANTECH\pg.log" -o "-p 5432" start
    )
)

echo  [*] Launching server... (Press Ctrl+C to stop)
echo.
echo  Open your browser to: http://localhost:8080/index.html
echo.

cybershield_server.exe
