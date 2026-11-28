# Guide de contribution

Merci de votre intérêt pour **PCMopping** ! Ce projet vise à rester accessible à tous, sobre sur le plan visuel, robuste techniquement et exempt de toute télémétrie.

---

## Principes du projet

1. **100 % local et transparent** : aucune connexion réseau sortante ni collecte de données utilisateur ne doit être ajoutée dans l'application.
2. **Sécurité par défaut** :
   - Les catégories à risque (`browser_history`, `browser_cookies`, `large_files`, `duplicate_files`, `windows_old`, `app_remnants`, etc.) restent **désélectionnées par défaut**.
   - Toute suppression sur disque ou registre doit respecter les protections en place (Corbeille / Quarantaine sans écrasement, sauvegarde `.reg` UTF-16LE, refus des jonctions NTFS, garde anti-placeholders OneDrive, échappement CSV).
3. **Design minimaliste Noir / Blanc / Gris** : toute modification d'interface doit rester harmonieuse en **Mode Nuit** et **Mode Jour**.
4. **Python pur** : pas de dépendance système externe inutile pour le packaging ou le fonctionnement courant.

---

## Configuration de l'environnement de développement

### Prérequis
- **Windows 10 ou Windows 11**
- **Python 3.10+** (Python 3.12+ recommandé)
- **Git**

### Installation locale

```powershell
git clone https://github.com/ArthurMages/PCMopping.git
cd PCMopping
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,build]"
```

Lancer l'application depuis les sources :

```powershell
python main.py
```

---

## Vérifications avant toute Pull Request

Exécutez impérativement les contrôles suivants après vos dernières modifications :

```powershell
# 1. Linter Ruff
ruff check .

# 2. Suite de tests unitaires et UI
python tests/test_pcmopping.py
```

Si vous touchez aux points d'entrée, au packaging (`installer/`, `build.bat`, `setup_main.py`) ou aux dépendances :

```powershell
# 3. Compilation des binaires locaux (dist\app et dist\installer)
cmd /c build.bat --nopause

# 4. Tests end-to-end sur les exécutables compilés
python tests/test_e2e_executables.py
```

---

## Conventions de code

- Respecter les règles définies dans `pyproject.toml` (`[tool.ruff]`, longueur de ligne `120`, règles `E`, `F`, `I`, `W`).
- Ajouter des docstrings concises aux nouvelles fonctions, classes et méthodes publiques.
- Éviter la duplication logique et garder les helpers clairs et testables.
- Si vous modifiez l'interface graphique, vérifiez visuellement les écrans impactés en **Mode Nuit** et en **Mode Jour**.

---

## Soumettre une Pull Request

1. Créez une branche dédiée depuis `main` (`feat/...`, `fix/...`, `docs/...`).
2. Ajoutez ou mettez à jour les tests correspondants dans `tests/`.
3. Actualisez `README.md` et `CHANGELOG.md` si la contribution modifie une fonctionnalité, une option CLI ou le comportement utilisateur.
4. Ouvrez une Pull Request en renseignant le modèle fourni.
