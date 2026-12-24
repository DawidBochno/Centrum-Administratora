@echo off
title Budowanie EXE - Centrum Administratora
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"

py -3 -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>nul
if errorlevel 1 (
    echo BLAD: potrzebny Python 3.11+ - tylko na komputerze, na ktorym budujesz.
    goto :blad
)
py -3 -c "import PyInstaller, openpyxl, asn1crypto, win32com.client, tkinter" >nul 2>nul
if errorlevel 1 (
    echo Brakuje bibliotek. Nacisnij klawisz, aby je pobrac z internetu,
    echo albo zamknij okno, aby przerwac.
    pause >nul
    py -3 -m pip install -r requirements.txt pyinstaller
    if errorlevel 1 goto :blad
)

set "W=OUTPUT\exe"
if exist "%W%" rmdir /s /q "%W%"
if exist "%W%" goto :blad
echo === Budowanie (ok. minuty) ===
py -3 -m PyInstaller --onefile --windowed --log-level WARN --name CentrumAdministratora ^
    --exclude-module PIL --exclude-module numpy --exclude-module pandas --exclude-module lxml ^
    --exclude-module matplotlib --exclude-module scipy --exclude-module cryptography ^
    --paths . --distpath "%W%\Centrum Administratora" --workpath "%W%\praca" --specpath "%W%\praca" centrum.py
if errorlevel 1 goto :blad

echo === Test gotowego pliku ===
type nul > "%W%\Centrum Administratora\NIE_AKTUALIZUJ"
"%W%\Centrum Administratora\CentrumAdministratora.exe" --selftest --gui > "%W%\test.log" 2>&1
if errorlevel 1 (
    echo BLAD testu - szczegoly w %W%\test.log
    goto :blad
)
rem test mogl zapisac pliki obok programu - do paczki ida tylko te ponizej
for /d %%D in ("%W%\Centrum Administratora\*") do rmdir /s /q "%%D"

mkdir "%W%\Centrum Administratora\docs"
copy /y docs\INSTYTUCJA.md "%W%\Centrum Administratora\docs\" >nul
copy /y docs\tryb.png "%W%\Centrum Administratora\docs\" >nul
powershell -NoProfile -Command "Compress-Archive -Force -Path 'OUTPUT\exe\Centrum Administratora' -DestinationPath 'OUTPUT\Centrum-Administratora-exe.zip'"
if errorlevel 1 goto :blad

echo.
echo Gotowe: OUTPUT\Centrum-Administratora-exe.zip
echo Na komputerze docelowym wystarczy rozpakowac i uruchomic CentrumAdministratora.exe
if not "%~1"=="/cicho" pause
exit /b 0

:blad
echo Budowanie nieudane.
if not "%~1"=="/cicho" pause
exit /b 1
