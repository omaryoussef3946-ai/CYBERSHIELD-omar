@echo off
title CyberShield - Build Server
color 0E
cls

echo.
echo  =========================================================
echo   CyberShield - Compiling Backend Server & Test Suite
echo  =========================================================
echo.

cd /d "%~dp0backend"

echo  [*] Setting up Visual Studio 2022 build environment...
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" > nul 2>&1

echo  [*] Compiling CyberShield Server (with PostgreSQL libpq + Windows CNG + WinHTTP)...
echo.

cl /std:c++17 /EHsc /utf-8 /O2 /DHAVE_LIBPQ=1 /D_CRT_SECURE_NO_WARNINGS /I. /Ipgsql_sdk\include /Fe:cybershield_server.exe ^
   main.cpp routes.cpp crypto.cpp database.cpp auth.cpp phishing.cpp password_analyzer.cpp vault.cpp ^
   pgsql_sdk\lib\libpq.lib ws2_32.lib crypt32.lib bcrypt.lib winhttp.lib

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo  [ERROR] Server build FAILED.
    pause
    exit /b 1
)

echo.
echo  [*] Compiling CyberShield Unit & Integration Test Suite...
cl /std:c++17 /EHsc /utf-8 /O2 /DHAVE_LIBPQ=1 /D_CRT_SECURE_NO_WARNINGS /I. /Ipgsql_sdk\include /Fe:cybershield_tests.exe ^
   test_runner.cpp crypto.cpp database.cpp auth.cpp phishing.cpp password_analyzer.cpp vault.cpp ^
   pgsql_sdk\lib\libpq.lib ws2_32.lib crypt32.lib bcrypt.lib winhttp.lib

if %ERRORLEVEL% == 0 (
    echo.
    echo  =========================================================
    echo   [SUCCESS] Build completed successfully!
    echo   [INFO]    Run START_SERVER.bat to launch the server
    echo  =========================================================
) else (
    echo.
    echo  =========================================================
    echo   [ERROR] Test suite build FAILED.
    echo  =========================================================
)

echo.
pause
