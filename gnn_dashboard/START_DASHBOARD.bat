@echo off
setlocal
cd /d "%~dp0.."
if not exist ".venv\Scripts\python.exe" (
  echo Project virtual environment not found. Put gnn_dashboard directly inside D:\gnn-cyber-detection.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" "gnn_dashboard\server.py"
pause
