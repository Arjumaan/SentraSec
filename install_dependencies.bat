@echo off
title SentraSec - Dependency Installer
echo ========================================================
echo   INSTALLING DEPENDENCIES
echo ========================================================
echo.

echo [1/2] Installing Backend Python Dependencies...
cd backend
pip install -r requirements.txt
if %errorlevel% neq 0 (
    echo.
    echo [!] Error installing Python dependencies.
    echo     Please make sure Python is installed and 'pip' is in your PATH.
    pause
    exit /b
)
cd ..

echo.
echo [2/2] Installing Frontend Node Dependencies...
cd frontend
call npm install
if %errorlevel% neq 0 (
    echo.
    echo [!] Error installing Node dependencies.
    echo     Please make sure Node.js is installed.
    pause
    exit /b
)
cd ..

echo.
echo ========================================================
echo   INSTALLATION COMPLETE
echo ========================================================
echo.
echo You can now run 'run_system.bat' to start the application.
pause
