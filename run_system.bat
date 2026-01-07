@echo off
title SentraSec Controller
echo ========================================================
echo   SENTRASEC - AI DEFENSE SYSTEM CONTROLLER
echo ========================================================
echo.

:: Create data directories if they don't exist
if not exist "data\sample" mkdir "data\sample"
if not exist "data\threats" mkdir "data\threats"
if not exist "models\trained" mkdir "models\trained"
if not exist "logs" mkdir "logs"

echo [1/3] Checking environment...
:: Check if Node is installed
node --version >nul 2>&1
if %errorlevel% neq 0 (
    echo Error: Node.js is not installed or not in PATH.
    pause
    exit /b
)

:: Check if Python is installed
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo Error: Python is not installed or not in PATH.
    pause
    exit /b
)

echo [2/3] Generating demo data...
start "Generate Data" /wait cmd /c "cd backend && python demo_data.py"

echo [3/3] Starting services...
echo.
echo Starting Backend Server (Port 8000)...
start "AI Threat Detection - Backend API" cmd /k "cd backend && python main.py"

echo Starting Frontend Dashboard (Port 3000)...
start "AI Threat Detection - SOC Dashboard" cmd /k "cd frontend && npm run dev"

echo.
echo ========================================================
echo   SYSTEM RUNNING
echo ========================================================
echo   - Backend API:       http://localhost:8000
echo   - API Docs:          http://localhost:8000/docs
echo   - SOC Dashboard:     http://localhost:3000
echo.
echo   Press any key to close the controller (servers will keep running)...
pause
