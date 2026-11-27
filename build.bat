@echo off
chcp 65001 >nul
echo.
echo  ================================================
echo  PCMopping - Construction de l'installateur Windows
echo  ================================================
echo.

echo [1/5] Verification d'Inno Setup 6...
set "ISCC="
for /f "delims=" %%I in ('where ISCC.exe 2^>nul') do if not defined ISCC set "ISCC=%%I"
if not defined ISCC if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not defined ISCC if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if not defined ISCC (
    echo ERREUR : Inno Setup 6 est requis pour creer l'installateur.
    echo Telechargez-le depuis https://jrsoftware.org/isinfo.php
    if /i "%~1" neq "--nopause" pause
    exit /b 1
)

echo.
echo [2/5] Verification de Python et des dependances...
python -c "import customtkinter, psutil, send2trash, darkdetect, PIL, PyInstaller" >nul 2>&1
if %ERRORLEVEL% neq 0 (
    python -m pip install -r requirements.txt
    if %ERRORLEVEL% neq 0 (
        echo ERREUR : Impossible d'installer les dependances.
        if /i "%~1" neq "--nopause" pause
        exit /b 1
    )
)

echo.
echo [3/5] Generation de l'icone PCMopping...
python generate_icon.py
if %ERRORLEVEL% neq 0 (
    echo ERREUR : Impossible de generer l'icone.
    if /i "%~1" neq "--nopause" pause
    exit /b 1
)

echo.
echo [4/5] Compilation du programme avec PyInstaller...
python -m PyInstaller --noconfirm --clean --onefile --windowed --name "PCMopping" ^
    --paths "." ^
    --icon "assets\icon.ico" ^
    --add-data "assets\icon.ico;assets" ^
    --hidden-import=customtkinter ^
    --hidden-import=psutil ^
    --hidden-import=send2trash ^
    --hidden-import=darkdetect ^
    --hidden-import=PIL ^
    --collect-all=customtkinter ^
    --exclude-module unittest ^
    --exclude-module pydoc ^
    --exclude-module doctest ^
    --exclude-module pytest ^
    --exclude-module tkinter.test ^
    main.py

if %ERRORLEVEL% neq 0 (
    echo ERREUR : La compilation PyInstaller a echoue.
    if /i "%~1" neq "--nopause" pause
    exit /b 1
)

echo.
echo Compilation de l'installateur avec Inno Setup...
for /f "delims=" %%V in ('python -c "from pcmopping import __version__; print(__version__)"') do set "APP_VERSION=%%V"
if not defined APP_VERSION (
    echo ERREUR : Impossible de determiner la version de PCMopping.
    if /i "%~1" neq "--nopause" pause
    exit /b 1
)
"%ISCC%" /DAppVersion=%APP_VERSION% "installer\PCMopping.iss"
if %ERRORLEVEL% neq 0 (
    echo ERREUR : La compilation Inno Setup a echoue.
    if /i "%~1" neq "--nopause" pause
    exit /b 1
)

echo.
echo [5/5] Nettoyage des fichiers temporaires de build...
rmdir /s /q build 2>nul
del /q PCMopping.spec 2>nul

echo.
echo  ================================================
echo   Succes ! Installateur pret :
echo   dist\installer\PCMopping-Setup-%APP_VERSION%.exe
echo  ================================================
echo.
if /i "%~1" neq "--nopause" pause
