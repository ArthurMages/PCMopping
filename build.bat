@echo off
chcp 65001 >nul
setlocal EnableExtensions
title PCMopping - Compilation et packaging pur Python

set "NOPAUSE=0"
if /i "%~1"=="--nopause" set "NOPAUSE=1"

echo.
echo ============================================================
echo   PCMopping - Compilation EXE et Installateur Windows
echo ============================================================
echo.

set "PY="
for %%C in ("venv\Scripts\python.exe" "..\.venv\Scripts\python.exe") do (
    if not defined PY if exist "%%~C" (
        "%%~C" installer\pack_payload.py --check-env >nul 2>&1
        if not errorlevel 1 set "PY=%%~fC"
    )
)
if not defined PY (
    python installer\pack_payload.py --check-env >nul 2>&1
    if not errorlevel 1 set "PY=python"
)
if not defined PY (
    py -3 installer\pack_payload.py --check-env >nul 2>&1
    if not errorlevel 1 (
        echo [ERREUR] Utilisez un environnement virtuel sain ^(ex: py -3 -m venv venv^) car le Python par defaut est incomplet.
    ) else (
        echo [ERREUR] Aucun interpreteur Python sain detecte ^(verifier la stdlib, notamment typing.py^).
    )
    goto :fail
)

echo [*] Interpreteur retenu : "%PY%"

for /f "usebackq delims=" %%V in (`"%PY%" installer\pack_payload.py --version`) do set "APP_VERSION=%%V"
if "%APP_VERSION%"=="" goto :fail
echo [*] Version detectee : %APP_VERSION%

"%PY%" -c "import customtkinter, psutil, send2trash, darkdetect, PIL, PyInstaller" >nul 2>&1
if errorlevel 1 (
    echo [*] Installation des dependances Python...
    "%PY%" -m pip install -r requirements.txt pyinstaller
    if errorlevel 1 (
        echo [ERREUR] Echec de l'installation des dependances Python.
        goto :fail
    )
)

echo [1/5] Generation de l'icone monochrome assets\icon.ico...
"%PY%" generate_icon.py
if errorlevel 1 (
    echo [ERREUR] Echec de generate_icon.py.
    goto :fail
)

if exist "build" rmdir /s /q "build"
if exist "dist\app" rmdir /s /q "dist\app"
if exist "dist\installer" rmdir /s /q "dist\installer"

echo [2/5] Compilation de l'application locale (dist\app\PCMopping\PCMopping.exe)...
"%PY%" -m PyInstaller ^
    --noconfirm ^
    --clean ^
    --windowed ^
    --onedir ^
    --name "PCMopping" ^
    --icon "%CD%\assets\icon.ico" ^
    --distpath "%CD%\dist\app" ^
    --workpath "%CD%\build\app" ^
    --specpath "%CD%\build" ^
    --add-data "%CD%\assets\icon.ico;assets" ^
    --hidden-import customtkinter ^
    --hidden-import darkdetect ^
    --hidden-import PIL ^
    --hidden-import PIL.Image ^
    --hidden-import psutil ^
    --hidden-import send2trash ^
    "%CD%\main.py"

if errorlevel 1 (
    echo [ERREUR] Echec de la compilation PyInstaller de l'application.
    goto :fail
)

echo [3/5] Creation de l'archive embarquee (build\payload.zip)...
"%PY%" installer\pack_payload.py "%CD%\dist\app\PCMopping" "%CD%\build\payload.zip"
if errorlevel 1 (
    echo [ERREUR] Echec de la creation de payload.zip.
    goto :fail
)

echo [4/5] Compilation de l'installateur Windows (dist\installer\PCMopping-Setup-%APP_VERSION%.exe)...
"%PY%" -m PyInstaller ^
    --noconfirm ^
    --clean ^
    --windowed ^
    --onefile ^
    --name "PCMopping-Setup-%APP_VERSION%" ^
    --icon "%CD%\assets\icon.ico" ^
    --distpath "%CD%\dist\installer" ^
    --workpath "%CD%\build\setup" ^
    --specpath "%CD%\build" ^
    --add-data "%CD%\assets\icon.ico;assets" ^
    --add-data "%CD%\build\payload.zip;." ^
    --hidden-import customtkinter ^
    --hidden-import darkdetect ^
    --hidden-import PIL ^
    "%CD%\setup_main.py"

if errorlevel 1 (
    echo [ERREUR] Echec de la compilation de l'installateur.
    goto :fail
)

echo [5/5] Verification de l'integrite des binaires compiles...
"%PY%" installer\pack_payload.py --verify-exe "%CD%\dist\app\PCMopping\PCMopping.exe"
if errorlevel 1 goto :fail
"%PY%" installer\pack_payload.py --verify-exe "%CD%\dist\installer\PCMopping-Setup-%APP_VERSION%.exe"
if errorlevel 1 goto :fail

if exist "build" rmdir /s /q "build"

echo.
echo [SUCCES] Packaging termine :
echo   - Application locale : dist\app\PCMopping\PCMopping.exe
echo   - Installateur .exe  : dist\installer\PCMopping-Setup-%APP_VERSION%.exe
echo.
if "%NOPAUSE%"=="0" pause
exit /b 0

:fail
echo.
echo [ECHEC] La generation a echoue.
if "%NOPAUSE%"=="0" pause
exit /b 1
