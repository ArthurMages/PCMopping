# Historique des versions (Changelog)

Toutes les évolutions notables de **PCMopping** sont documentées dans ce fichier, selon le format [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et la gestion de version [SemVer](https://semver.org/lang/fr/).

---

## [À venir]

### Ajouté
- Workflow CI dédié (`.github/workflows/ci.yml`) sur `push` / `pull_request` avec contrôle Ruff, tests unitaires, build Windows et tests E2E.
- Génération automatique de `SHA256SUMS.txt` pour les prochaines releases CI (`.github/workflows/release.yml`).
- Fichiers de gouvernance et standards GitHub (`CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, formulaires d'issues YAML, template de PR, Dependabot, `.editorconfig`, `.gitattributes`).
- Visuels monochromes et captures d'écran annotées dans `README.md`.

---

## [1.1.4] — 2026-11-28

### Corrigé
- Ajustement des largeurs de colonnes dans l'explorateur des résultats (`ResultsPage._COL_SPECS`) afin d'éviter la troncature de la colonne **Conseil local** sur la résolution par défaut (`1180x640`).
- Correction de l'empilement des cartes dans la page **Quarantaine** (`QuarantinePage`) entre la colonne de texte et les boutons `Restaurer` / `Supprimer`.

### Documentation
- Refonte complète du `README.md` alignée sur les fonctionnalités réellement implémentées (27 catégories, conseiller hors ligne, quarantaine, registre, outils système, installateur Python et options CLI).

---

## [1.1.3] — 2026-11-27

### Corrigé
- Vérification non bloquante de l'écriture du dossier d'installation (`can_write_install_dir` via `os.open` exclusif) résolvant un blocage possible dans l'assistant d'installation.
- Redirection sûre des flux `sys.stdout` / `sys.stderr` dans `pcmopping.ui.ensure_stdio_streams` et sélection automatique d'un interpréteur Python sain dans `build.bat` et `installer/pack_payload.py` (`--check-env`, `--verify-exe`).

### Ajouté
- Suite de tests end-to-end (`tests/test_e2e_executables.py`) validant le contenu PyInstaller, l'ouverture des fenêtres compilées et un cycle complet d'installation, exécution et désinstallation.

---

## [1.1.2] — 2026-11-27

### Corrigé
- Correction des crashs `NoneType` liés à `sys.stdout` / `sys.stderr` lorsque `PCMopping.exe` et `PCMopping-Setup-*.exe` sont compilés en mode `--windowed`.

---

## [1.1.1] — 2026-11-26

### Modifié
- Refactorisation des exports publics (`pcmopping.core`, `pcmopping.ui`), mise en conformité Ruff et protection renforcée contre la traversée de points de jonction NTFS dans le broyeur de fichiers (`shred_path`).

---

## [1.1.0] — 2026-11-26

### Ajouté
- Installateur et désinstallateur graphiques 100 % Python (`SetupWizardApp`, `UninstallWizardApp`) avec choix du dossier local et création optionnelle de raccourcis Bureau / Menu Démarrer via parseur/générateur binaire MS-SHLLINK.
- Interface minimaliste monochrome (**Mode Nuit** / **Mode Jour**) étendue à l'application et aux assistants d'installation/désinstallation.
- Durcissement sécurité : quarantaire sur le même volume, journal d'audit JSONL local et gestion stricte des modes de suppression.

---

## [1.0.0] — 2026-11-25

### Ajouté
- Première version publique de PCMopping avec moteur d'analyse 27 catégories, conseiller local hors ligne, analyseur disque, nettoyeur de registre `.reg`, outils système et pipeline GitHub Actions de build/release Windows.
