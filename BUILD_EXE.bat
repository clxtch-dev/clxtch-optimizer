@echo off
setlocal EnableExtensions DisableDelayedExpansion
pushd "%~dp0" || exit /b 1

if exist "venv\Scripts\python.exe" goto install
where py.exe >nul 2>&1
if errorlevel 1 goto find_python
py -3.12 -c "import tkinter" >nul 2>&1
if errorlevel 1 goto try_launcher
py -3.12 -m venv venv
if errorlevel 1 goto failed
goto install

:try_launcher
py -3 -c "import sys, tkinter; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
if errorlevel 1 goto find_python
py -3 -m venv venv
if errorlevel 1 goto failed
goto install

:find_python
where python.exe >nul 2>&1
if errorlevel 1 goto missing
python -c "import sys, tkinter; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
if errorlevel 1 goto missing
python -m venv venv
if errorlevel 1 goto failed

:install
"venv\Scripts\python.exe" -c "import sys, tkinter; sys.exit(sys.version_info < (3, 10))"
if errorlevel 1 goto failed
"venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt
if errorlevel 1 goto failed
"venv\Scripts\python.exe" -m PyInstaller --noconfirm --onefile --windowed --uac-admin --name "clxtch_Optimizer" --collect-data customtkinter main.py
if errorlevel 1 goto failed
if not exist "dist\clxtch_Optimizer.exe" goto failed
move /y "dist\clxtch_Optimizer.exe" "clxtch_Optimizer.exe" >nul
if errorlevel 1 goto failed
"venv\Scripts\python.exe" -c "from pathlib import Path; import shutil; target = Path.cwd() / 'build' / 'clxtch_Optimizer'; assert target.resolve() == target, 'Build directory redirects outside the expected path'; shutil.rmtree(target) if target.exists() else None"
if errorlevel 1 goto failed
if exist "build\" rmdir "build" 2>nul
if exist "dist\" rmdir "dist" 2>nul
if exist "clxtch_Optimizer.spec" del /q "clxtch_Optimizer.spec"
echo Built "%CD%\clxtch_Optimizer.exe"
popd
if /i not "%~1"=="--no-pause" pause
exit /b 0

:missing
echo Python 3.10 or newer with Tkinter is required. Python 3.12 is recommended.
:failed
echo Build failed. Review the output above.
popd
if /i not "%~1"=="--no-pause" pause
exit /b 1
