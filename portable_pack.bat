@echo off
setlocal
cd /d "%~dp0"
python -m PyInstaller --clean --noconfirm Kanso.spec
if errorlevel 1 exit /b 1
copy /y "README_*.txt" "dist\Kanso\" >nul
if errorlevel 1 exit /b 1
echo Done: dist\Kanso\Kanso.exe
endlocal
