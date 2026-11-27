@echo off
chcp 65001 >nul
echo.
echo  ================================================
echo   PCMopping - Construction de l'executable (.exe)
echo  ================================================
echo.

echo [1/4] Verification de Python et des dependances...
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
echo [2/4] Generation de l'icone PCMopping...
python generate_icon.py
if %ERRORLEVEL% neq 0 (
    echo ERREUR : Impossible de generer l'icone.
    if /i "%~1" neq "--nopause" pause
    exit /b 1
)

echo.
echo [3/4] Compilation avec PyInstaller...
python -m PyInstaller --noconfirm --onefile --windowed --name "PCMopping" ^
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
echo [4/4] Nettoyage des fichiers temporaires de build...
rmdir /s /q build 2>nul
del /q PCMopping.spec 2>nul

echo.
echo  ================================================
echo   Succes ! Executable pret : dist\PCMopping.exe
echo  ================================================
echo.
if /i "%~1" neq "--nopause" pause
