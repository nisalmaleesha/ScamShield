@echo off
title ScamShield Backend Server (Port 5000)
echo ========================================================
echo   ScamShield AI & Domain Intelligence Server
echo   MaxMind GeoLite2 & Google Safe Browsing Active
echo ========================================================
echo.
cd /d "%~dp0ml_backend"
python app.py
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [ERROR] Flask backend failed to start.
    echo Please make sure dependencies are installed: pip install flask flask-cors requests scikit-learn joblib
    pause
)
