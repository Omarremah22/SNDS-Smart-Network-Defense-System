@echo off
rem Rebuilds SNDS_exe\SNDS.exe from SNDS.py
rem (keeps SNDS_exe\rules.txt, logs and saved captures if they already exist)
cd /d "%~dp0"
venv\Scripts\python.exe -m PyInstaller SNDS.py --name SNDS --onedir --windowed --uac-admin --icon "%~dp0assets\snds.ico" --version-file "%~dp0version_info.txt" --add-data "%~dp0assets;assets" --noconfirm --clean --distpath _build\dist --workpath _build\work --specpath _build --collect-submodules scapy.layers --collect-data pyshark --collect-submodules sklearn.ensemble --collect-submodules sklearn.tree --hidden-import sklearn.preprocessing._data
if errorlevel 1 exit /b 1
if not exist SNDS_exe mkdir SNDS_exe
if exist SNDS_exe\_internal rmdir /s /q SNDS_exe\_internal
robocopy _build\dist\SNDS SNDS_exe /E /NFL /NDL /NJH /NJS >nul
copy /y model.pkl SNDS_exe\ >nul & copy /y fmap.pkl SNDS_exe\ >nul & copy /y pmap.pkl SNDS_exe\ >nul & copy /y scaler.pkl SNDS_exe\ >nul
if not exist SNDS_exe\rules.txt copy rules.txt SNDS_exe\ >nul
rmdir /s /q _build
echo Done: SNDS_exe\SNDS.exe

