# PCMopping

**PCMopping** est une suite de nettoyage, d'inspection et de maintenance Windows développée en **Python** (`CustomTkinter`, `psutil`, `send2trash`, `Pillow`, `darkdetect`, `winreg`, `ctypes`, `PyInstaller`), dotée d'une interface minimaliste monochrome (**Mode Nuit `#09090B`** / **Mode Jour `#FAFAFA`**).

Conçue comme une alternative complète, transparente et accessible à tous, l'application analyse un poste Windows sur **27 catégories**, inspecte l'espace disque et le Registre Windows avec sauvegarde `.reg`, pilote les outils système courants et intègre un installateur/désinstallateur graphique dédié en Python.

---

## Fonctionnalités

### 1. Nettoyeur PC & Explorateur de fichiers (27 catégories)
- **4 modes d'analyse** :
  - **Bilan Rapide** : fichiers temporaires, caches navigateurs (**Edge, Chrome, Brave, Opera, Vivaldi, Firefox** — tous profils détectés), caches d'applications (**Discord, VS Code, Slack, Teams, Spotify, Steam, Epic, GPU**), caches Store/Xbox/UWP, journaux (`.log`, `.etl`), crash dumps (`.dmp`, `.mdmp`, WER), caches paquets & dev (`pip`, `uv`, `npm`, `NuGet`, `Composer`, `__pycache__`, `.pytest_cache`), Delivery Optimization, Prefetch orphelins et raccourcis fantômes.
  - **Profil Utilisateur Complet** : inspection approfondie du profil Windows (Bureau, Documents, Téléchargements avec prise en charge OneDrive KFM et dossiers Windows localisés).
  - **Poste Complet** : revue de l'ensemble des lecteurs locaux fixes (`C:\`, `D:\`, …) avec exclusion des répertoires critiques système.
  - **Dossier Personnalisé** : analyse ciblée de n'importe quel dossier ou lecteur choisi.
- **Détection des fichiers fantômes, inutilisés et volumineux** :
  - Parseur binaire **MS-SHLLINK (`.lnk`)** pur Python pour détecter les raccourcis cassés sans lancer de processus PowerShell ni COM.
  - Téléchargements incomplets (`.crdownload`, `.part`, `.partial`, `.opdownload`), verrous Office (`~$*`), fichiers `0 octet` (hors marqueurs de code `__init__.py`, `.gitkeep`…) et dossiers vides.
  - Prefetch orphelins et détection heuristique des résidus potentiels dans `AppData` (`app_remnants`).
  - Fichiers inutilisés depuis *N* jours, anciens installateurs et **doublons exacts** (taille + pré-signature + **SHA-256** complet, en ignorant les placeholders cloud OneDrive sans déclencher leur téléchargement).
  - Les catégories sensibles (`browser_history`, `browser_cookies`, `browser_sessions`, `unused_files`, `large_files`, `duplicate_files`, `backup_files`, `windows_old`, `app_remnants`…) restent **désélectionnées par défaut**.
- **Explorateur interactif (`ttk.Treeview` paginé)** :
  - Recherche en temps réel, filtres par catégorie, niveau de risque ou taille minimale, tri par colonne, cases à cocher individuelles, menu contextuel (`Ouvrir dans l'Explorateur`, `Copier le chemin`, `Ajouter aux exclusions`, `Supprimer`) et export **CSV** (protégé contre l'injection de formules) / **JSON**.
  - Modes de nettoyage au choix : **Corbeille Windows** (sélectionnée par défaut lorsque disponible), **Quarantaine PCMopping** (restaurable, rétention par défaut de 90 jours), suppression définitive standard ou broyage (1 ou 3 passes).

### 2. Conseiller local hors ligne
- Calcule instantanément et sans connexion réseau une recommandation explicable à partir des métadonnées (catégorie détectée, risque, extension, chemin, ancienneté).
- Affiche l'un des quatre verdicts : `À supprimer (sûr)`, `Probablement inutile`, `À vérifier` ou `Important — Conserver`, accompagné d'un indice heuristique sur 100 et d'une explication textuelle.
- Protège explicitement les fichiers sensibles et fichiers d'environnement (`.env`, clés privées, bases, documents, médias, archives, code source) et distingue les anciens programmes d'installation dans `Téléchargements`.
- Le conseiller ne modifie jamais automatiquement la sélection ni les fichiers sur disque.

### 3. Quarantaine, Historique & Journal d'audit local
- **Quarantaine** : déplace les éléments vers un dossier dédié sur le **même volume** sans recopie inutile ; la restauration remet le fichier à son emplacement d'origine et refuse tout écrasement d'un fichier créé entre-temps. Les éléments expirés sont purgés automatiquement au démarrage selon la durée configurée (1 à 365 jours, 90 jours par défaut).
- **Journal d'audit** : enregistre localement au format JSONL les opérations de nettoyage, quarantaine, restauration, purge, registre et broyage dans `%LOCALAPPDATA%\PCMopping\Audit\` (chemins et métadonnées uniquement, aucune donnée envoyée sur le réseau).

### 4. Analyseur d'espace disque visuel
- Répartition par types de fichiers (`Vidéos`, `Images`, `Audio`, `Archives`, `Documents`, `Programmes`, `Code`, `Autres`).
- Arborescence interactive des dossiers triée par taille cumulée, pourcentage et nombre de fichiers.
- Classement exact **Top 200 des plus gros fichiers** avec ouverture directe dans l'Explorateur Windows.

### 5. Nettoyeur de Registre Windows (`winreg`)
- Inspecte les entrées orphelines vérifiables sur disque (`Uninstall`, `App Paths`, `MuiCache`, entrées `Run` mortes, `SharedDLLs`, et historiques MRU en option).
- Génère automatiquement une **sauvegarde `.reg` restaurable** (UTF-16LE `Windows Registry Editor Version 5.00`) dans `%APPDATA%\PCMopping\backups\` avant toute suppression.

### 6. Outils Système (6 onglets)
- **Démarrage** : gestion des entrées `HKCU`/`HKLM` `Run` (32 & 64 bits) et dossiers Démarrage avec état `StartupApproved` et activation/désactivation.
- **Programmes** : liste des applications installées (32-bit, 64-bit, utilisateur), lancement sécurisé du désinstalleur ou suppression des entrées orphelines.
- **Extensions** : inventaire des extensions des navigateurs (Chrome, Edge, Brave, Opera, Vivaldi, Firefox).
- **Tâches** : consultation et activation/désactivation des tâches planifiées Windows (`schtasks`).
- **Broyeur & Disque** : broyage sécurisé de fichiers/dossiers (1, 3 passes DoD 5220.22-M ou 7 passes, avec obfuscation de nom et blocage des jonctions NTFS / liens multiples) et nettoyeur d'espace libre (réserve minimale de 256 Mo préservée).
- **Processus & DNS** : suivi CPU/RAM en direct, arrêt contrôlé de processus non critiques, vidage du cache DNS (`ipconfig /flushdns`) et vidage de la Corbeille Windows.

### 7. Tableau de bord, Thème Jour/Nuit & Automatisation
- Tableau de bord matériel & système (OS/Build, CPU, GPU/carte mère, RAM, uptime, espace disque, état de la Corbeille).
- **Mode Jour / Mode Nuit** monochrome commutable en un clic depuis le menu latéral ou dans Paramètres (ainsi que dans l'installateur et le désinstallateur).
- Planification hebdomadaire optionnelle (`PCMopping_AutoClean` via le Planificateur de tâches Windows et `--auto-clean`), élévation UAC (`Relancer en Admin`), liste blanche d'exclusions et préférences stockées dans `%APPDATA%\PCMopping\`.

### Sécurité et limites connues
- Les préférences système optionnelles sous `HKLM\Software\Policies\PCMopping` sont respectées en lecture seule si présentes, sans jamais restreindre l'usage standard sur un ordinateur personnel.
- Le broyage par réécriture multi-passes ne garantit pas l'effacement physique des données sur SSD (wear leveling), supports flash, systèmes copy-on-write, fichiers synchronisés dans le cloud ou clichés instantanés ; utilisez le chiffrement complet du volume pour les données sensibles.
- Les journaux d'audit locaux restent consultables dans le profil Windows et ne constituent pas un journal infalsifiable face à un administrateur local.

---

## Installation & Lancement

### Installer l'application Windows (recommandé)
1. Téléchargez **`PCMopping-Setup-<version>.exe`** depuis la page [Dernière version de PCMopping](https://github.com/ArthurMages/PCMopping/releases/latest).
2. Lancez l'installateur graphique :
   - Choisissez le **dossier d'installation local** (par défaut `%LOCALAPPDATA%\Programs\PCMopping`, modifiable via **Parcourir…**).
   - Cochez ou décochez la création du **raccourci sur le Bureau** et dans le **Menu Démarrer**.
3. Cliquez sur **Installer**, puis sur **Terminer** (avec option de lancement immédiat).

Python n'est pas nécessaire sur l'ordinateur cible. La désinstallation propre est accessible depuis les *Applications installées* de Windows, le raccourci **Désinstaller PCMopping** du Menu Démarrer ou avec `PCMopping.exe --uninstall`.

*(Note : l'exécutable n'étant pas signé numériquement par un certificat éditeur, Windows SmartScreen peut afficher un avertissement lors du premier lancement.)*

### Lancer depuis les sources (développement)
```bash
python -m pip install -r requirements.txt
python main.py
```
Ou lancez `setup.bat`. Installation en mode éditable :
```bash
python -m pip install -e .
pcmopping
```

### Options en ligne de commande
- `PCMopping.exe --auto-clean` *(ou `python main.py --auto-clean`)* : nettoyage rapide silencieux des éléments sans risque (`risk == "low"`).
- `PCMopping.exe --auto-clean --path "C:\Chemin\Cible"` : nettoyage automatique ciblé sur un dossier précis.
- `PCMopping.exe --uninstall` *(optionnellement `--silent`)* : lance l'assistant de désinstallation locale.

---

## Compilation & Tests automatisés

### Compiler l'application et l'installateur `.exe`
Exécutez `build.bat` (100 % Python + PyInstaller, aucune dépendance externe). Le script vérifie l'intégrité de l'interpréteur Python (`--check-env`), compile l'application locale (`dist\app\PCMopping\PCMopping.exe`), génère `PCMopping-Setup-<version>.exe` dans `dist\installer\` puis vérifie les archives compilées (`--verify-exe`).

### Exécuter les vérifications
```bash
# Linter Ruff
ruff check .

# Suite de tests unitaires et UI (sans compilation préalable requise)
python tests/test_pcmopping.py

# Suite de tests end-to-end sur les binaires compilés dans dist/ (après build.bat)
python tests/test_e2e_executables.py
```

---

## Architecture du projet

```text
PCMopping/
├── main.py                         # Point d'entrée principal (GUI, --auto-clean, --uninstall)
├── setup_main.py                   # Point d'entrée de l'installateur graphique Windows
├── pyproject.toml                  # Métadonnées PEP 621, dépendances, ruff & pytest
├── LICENSE                         # Licence MIT
├── README.md                       # Documentation du projet
├── requirements.txt                # Dépendances Python
├── generate_icon.py                # Générateur de l'icône monochrome assets/icon.ico
├── setup.bat                       # Création venv, installation des dépendances & lancement
├── build.bat                       # Compilation PyInstaller (app locale & Setup .exe) + vérifications
├── .gitignore                      # Exclusions Git
├── installer/
│   └── pack_payload.py             # Packaging payload.zip, contrôle --check-env & --verify-exe
├── .github/
│   └── workflows/
│       └── release.yml             # CI Windows : tests unitaires, build.bat, tests E2E & Release GitHub
├── assets/
│   └── icon.ico                    # Icône applicative multi-résolution (16..256 px)
├── pcmopping/
│   ├── __init__.py                 # Version et métadonnées (__version__, __app_name__)
│   ├── core/
│   │   ├── __init__.py             # API publique des modules cœur
│   │   ├── ai_advisor.py           # Conseiller local explicable (100 % hors ligne)
│   │   ├── audit.py                # Journal d'audit JSONL local à rétention configurable
│   │   ├── cleanup.py              # Orchestration commune du nettoyage (Corbeille, Quarantaine, Broyeur)
│   │   ├── config.py               # Configuration JSON atomique & historique des actions
│   │   ├── disk_analyzer.py        # Analyseur d'espace disque (types, arborescence, Top 200)
│   │   ├── enterprise_policy.py    # Lecture optionnelle des restrictions HKLM\Software\Policies\PCMopping
│   │   ├── installer_ops.py        # Extraction Zip-Slip-safe, raccourcis, Registre Uninstall & désinstallation
│   │   ├── lnk_parser.py           # Parseur binaire MS-SHLLINK (.lnk) pur Python
│   │   ├── quarantine.py           # Quarantaine sur même volume, restauration & expiration
│   │   ├── registry_cleaner.py     # Scan/nettoyage Registre winreg + sauvegarde .reg UTF-16
│   │   ├── scanner.py              # Moteur d'analyse 27 catégories, doublons SHA-256 & garde cloud
│   │   ├── shortcuts.py            # Générateur MS-SHLLINK (.lnk) pur Python pour Bureau & Menu Démarrer
│   │   └── system_tools.py         # Specs PC, Démarrage, Programmes, Extensions, Tâches, Broyeur, Wiper, Processus, DNS, UAC
│   └── ui/
│       ├── __init__.py             # API publique UI et initialisation sûre des flux stdio
│       ├── app.py                  # Fenêtre principale, Tableau de bord, Analyse & Résultats
│       ├── setup_wizard.py         # Assistants graphiques d'installation & de désinstallation (Jour/Nuit)
│       ├── theme.py                # Palettes monochromes Sombre/Clair & styles ttk.Treeview
│       └── tools_pages.py          # Vues Disque, Registre, Outils Système (6 onglets), Quarantaine, Paramètres & Historique
└── tests/
    ├── test_pcmopping.py           # Suite de tests unitaires et UI
    └── test_e2e_executables.py     # Tests end-to-end sur PCMopping.exe & PCMopping-Setup-<version>.exe
```
