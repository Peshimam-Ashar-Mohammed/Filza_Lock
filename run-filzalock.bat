@echo off
setlocal
title FilzaLock Launcher
cd /d "%~dp0"

set "DIST_JAR=target\dist\filzalock-1.0.0.jar"
set "APP_EXE=packaging\output\FilzaLock\FilzaLock.exe"

echo ============================================
echo   FilzaLock v1.0.0 - Test Launcher
echo ============================================
echo.

if exist "%DIST_JAR%" (
    echo [INFO] Launching packaged JAR: %DIST_JAR%
    echo [INFO] Console logs will stay visible here for testing.
    echo.
    java -Dprism.lcdtext=false -jar "%DIST_JAR%" %*
    set "EXIT_CODE=%ERRORLEVEL%"
    if not "%EXIT_CODE%"=="0" (
        echo.
        echo [ERROR] FilzaLock exited with code %EXIT_CODE%.
        pause
    )
    exit /b %EXIT_CODE%
)

if exist "%APP_EXE%" (
    echo [INFO] Launching app image: %APP_EXE%
    start "" "%APP_EXE%" %*
    exit /b 0
)

echo [INFO] Built JAR not found. Building with Maven first...
call mvn -B package
if errorlevel 1 (
    echo.
    echo [ERROR] Maven build failed. Review errors above.
    pause
    exit /b 1
)

echo.
echo [INFO] Launching %DIST_JAR%...
java -Dprism.lcdtext=false -jar "%DIST_JAR%" %*
set "EXIT_CODE=%ERRORLEVEL%"
if not "%EXIT_CODE%"=="0" (
    echo.
    echo [ERROR] FilzaLock exited with code %EXIT_CODE%.
    pause
)
exit /b %EXIT_CODE%
