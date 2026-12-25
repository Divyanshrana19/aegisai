@echo off
setlocal EnableExtensions
title AegisAI / Protectial — Persistent Admin Console Wrapper

REM Always anchor to the repository root (non-elevated user context; no UAC/PATH/policy changes).
cd /d "%~dp0"
set "COMPOSE_FILE=%~dp0docker-compose.yml"

echo ============================================================================
echo  AegisAI / Protectial — Persistent Local Stack Operator Wrapper
echo  Mode: Standard non-elevated user session (host-safety compliant)
echo  Compose file: %COMPOSE_FILE%
echo  Legacy DB volume preserved untouched: aegisai_aegisai_pgdata
echo ============================================================================
echo.

where docker >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Docker CLI was not found on PATH.
    echo         Start Docker Desktop or ensure docker.exe is available, then retry.
    pause
    exit /b 1
)

docker info >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Docker daemon is not responding.
    echo         Please open Docker Desktop manually and wait until it is running.
    pause
    exit /b 1
)

echo [STEP 1/3] Building and starting persistent Docker containers...
docker compose -f "%COMPOSE_FILE%" up -d --build
if errorlevel 1 (
    echo [ERROR] docker compose up --build failed.
    goto MENU
)

echo.
echo [STEP 2/3] Waiting briefly for health checks...
timeout /t 4 /nobreak >nul

echo [STEP 3/3] Current container status:
docker compose -f "%COMPOSE_FILE%" ps

echo.
echo  UI:      http://localhost:5173
echo  API:     http://127.0.0.1:8000/docs
echo  Health:  http://localhost:5173/health/ready
echo.

:MENU
echo ----------------------------------------------------------------------------
echo  [1] Status and health check
echo  [2] Follow live logs (Ctrl+C returns to this console)
echo  [3] Provision or reset local user account (Argon2id bootstrap)
echo  [4] Rebuild and restart all containers (--build)
echo  [5] Restart containers
echo  [6] Open UI in default browser (http://localhost:5173)
echo  [7] Stop stack cleanly (preserves PostgreSQL data volume)
echo  [0] Exit wrapper (containers KEEP RUNNING persistently)
echo ----------------------------------------------------------------------------
set "CHOICE="
set /p "CHOICE=Select action [0-7]: "

if "%CHOICE%"=="1" goto DO_STATUS
if "%CHOICE%"=="2" goto DO_LOGS
if "%CHOICE%"=="3" goto DO_BOOTSTRAP
if "%CHOICE%"=="4" goto DO_REBUILD
if "%CHOICE%"=="5" goto DO_RESTART
if "%CHOICE%"=="6" goto DO_OPEN
if "%CHOICE%"=="7" goto DO_STOP
if "%CHOICE%"=="0" goto DO_EXIT
echo Invalid option "%CHOICE%". Please enter 0-7.
goto MENU

:DO_STATUS
echo.
docker compose -f "%COMPOSE_FILE%" ps
echo.
echo --- Backend readiness ---
powershell -NoProfile -Command "try { (Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 http://127.0.0.1:8000/health/ready).Content } catch { Write-Output ('UNAVAILABLE: ' + $_.Exception.Message) }"
echo --- Frontend proxy readiness ---
powershell -NoProfile -Command "try { (Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 http://localhost:5173/health/ready).Content } catch { Write-Output ('UNAVAILABLE: ' + $_.Exception.Message) }"
echo.
goto MENU

:DO_LOGS
echo.
echo Press Ctrl+C to stop following logs and return to the wrapper menu.
echo.
docker compose -f "%COMPOSE_FILE%" logs -f --tail=50
echo.
goto MENU

:DO_BOOTSTRAP
echo.
set "BS_USER="
set "BS_NAME="
set "BS_ROLE="
set /p "BS_USER=Username (e.g. secadmin or employee): "
if "%BS_USER%"=="" (
    echo Cancelled.
    goto MENU
)
set /p "BS_NAME=Display name (e.g. Security Admin): "
if "%BS_NAME%"=="" set "BS_NAME=%BS_USER%"
set /p "BS_ROLE=Role [SECURITY_ADMIN or EMPLOYEE]: "
if /I not "%BS_ROLE%"=="SECURITY_ADMIN" if /I not "%BS_ROLE%"=="EMPLOYEE" (
    echo [ERROR] Role must be SECURITY_ADMIN or EMPLOYEE.
    goto MENU
)
echo Note: password prompt is hidden and never logged (min 12 chars).
docker compose -f "%COMPOSE_FILE%" exec backend python -m app.auth.bootstrap --username "%BS_USER%" --display-name "%BS_NAME%" --role "%BS_ROLE%"
echo.
goto MENU

:DO_REBUILD
echo.
docker compose -f "%COMPOSE_FILE%" up -d --build
echo.
docker compose -f "%COMPOSE_FILE%" ps
echo.
goto MENU

:DO_RESTART
echo.
docker compose -f "%COMPOSE_FILE%" restart
echo.
docker compose -f "%COMPOSE_FILE%" ps
echo.
goto MENU

:DO_OPEN
start "" "http://localhost:5173"
goto MENU

:DO_STOP
echo.
docker compose -f "%COMPOSE_FILE%" down
echo Stack stopped. Data volume aegisai_fastapi_pgdata is preserved.
echo.
goto MENU

:DO_EXIT
echo.
echo Exiting operator wrapper. Containers remain running in the background
echo with restart policy "unless-stopped". Re-run start-aegisai.cmd anytime.
endlocal
exit /b 0
