@echo off
chcp 65001 >nul
echo.
echo  ================================================
echo   PCMopping - Construction de l'executable (.exe)
echo  ================================================
echo.

echo [1/4] Verification de Python et des dependances...
python -m pip install -r requirements.txt
if %ERRORLEVEL% neq 0 (
    echo ERREUR : Impossible d'installer les dependances.
    pause
    exit /b 1
)

echo.
echo [2/4] Generation de l'icone Windows...
python generate_icon.py
if %ERRORLEVEL% neq 0 (
    echo ERREUR : Impossible de generer l'icone.
    pause
    exit /b 1
)

echo.
echo [3/4] Compilation avec PyInstaller...
python -m PyInstaller --noconfirm --onefile --windowed --name "PCMopping" ^
    --icon "assets\icon.ico" ^
    --add-data "assets\icon.ico;assets" ^
    --hidden-import=customtkinter ^
    --hidden-import=psutil ^
    --hidden-import=send2trash ^
    --hidden-import=darkdetect ^
    --hidden-import=PIL ^
    --collect-all=customtkinter ^
    main.py

if %ERRORLEVEL% neq 0 (
    echo ERREUR : La compilation PyInstaller a echoue.
    pause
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
pause
