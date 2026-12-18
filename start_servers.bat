@echo off
echo ========================================================
echo Starting CIPHORA - Every Trace Matters
echo ========================================================
echo.
echo [Step 1/3] Ensuring Admin Account is ready...
python create_admin.py admin admin
echo.
echo [Step 2/4] Starting Ethers.js Blockchain Adapter (127.0.0.1:5055)...
start "CIPHORA Blockchain Adapter (Ethers.js)" cmd /k "npm run adapter"

echo [Step 3/4] Starting Backend Server (Flask on http://127.0.0.1:5000)...
start "CIPHORA Backend (Flask)" cmd /k "python run.py"

echo [Step 4/4] Starting Frontend Server (Vite on http://localhost:5173)...
start "CIPHORA Frontend (Vite)" cmd /k "cd frontend && npm run dev"

echo.
echo ========================================================
echo All services are starting in separate windows.
echo.
echo Admin Login Credentials:
echo   Username: admin
echo   Password: admin
echo   URL:      http://localhost:5173/admin/login
echo ========================================================
echo.
pause

