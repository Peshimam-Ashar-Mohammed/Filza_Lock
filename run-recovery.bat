@echo off
setlocal
title FilzaLock Standalone Recovery CLI
cd /d "%~dp0"

set "DIST_JAR=target\dist\filzalock-1.0.0.jar"
set "LIBS_DIR=target\dist\libs"

if not exist "%DIST_JAR%" (
    echo [ERROR] %DIST_JAR% not found. Run "mvn package" first or place this script beside filzalock-1.0.0.jar and libs\.
    exit /b 2
)

if "%~1"=="" (
    java -cp "%DIST_JAR%;%LIBS_DIR%\*" com.filza.lock.recovery.StandaloneRecoveryCli --dry-run
    echo.
    echo To restore all items, run:
    echo   run-recovery.bat --restore-all --report recovery-report.txt
    exit /b %ERRORLEVEL%
)

java -cp "%DIST_JAR%;%LIBS_DIR%\*" com.filza.lock.recovery.StandaloneRecoveryCli %*
exit /b %ERRORLEVEL%
