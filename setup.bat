@echo off
chcp 65001 >nul
echo.
echo  ================================================
echo   PCMopping - Installation et lancement
echo  ================================================
echo.

python --version >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo ERREUR : Python n'est pas installe ou absent du PATH.
    pause
    exit /b 1
)

if not exist "venv" (
    echo [1/3] Creation de l'environnement virtuel...
    python -m venv venv
) else (
    echo [1/3] Environnement virtuel existant detecte.
)

echo [2/3] Installation des dependances...
call venv\Scripts\activate
python -m pip install -r requirements.txt --quiet

echo [3/3] Lancement de PCMopping...
python main.py
