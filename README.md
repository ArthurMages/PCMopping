# PCMopping

**PCMopping** est une suite professionnelle de nettoyage, d'inspection et de maintenance Windows développée en **Python** (`CustomTkinter`, `psutil`, `send2trash`, `Pillow`, `winreg`, `ctypes`, `PyInstaller`), dotée d'une interface minimaliste monochrome (**Sombre / Clair**).

Conçue comme une alternative complète, rapide et transparente à **CCleaner**, elle permet de scanner l'ensemble d'un poste Windows sur **27 catégories**, de passer en revue chaque fichier détecté, de nettoyer le Registre avec sauvegarde `.reg`, d'analyser l'espace disque et de piloter les outils système avancés.

---

## ✨ Fonctionnalités complètes

### 1. 🔍 Nettoyeur PC & Explorateur complet (27 catégories)
- **4 modes d'analyse** :
  - **Bilan Rapide** : fichiers temporaires, caches navigateurs (Chrome, Edge, Brave, Opera, Vivaldi, Firefox — tous profils), caches d'applications (Discord, VS Code, Slack, Teams, Spotify, Steam, Epic, GPU), caches Store/Xbox/UWP, journaux, crash dumps, caches dev (`pip`, `uv`, `npm`, `NuGet`, `__pycache__`, `.pytest_cache`), Delivery Optimization, Prefetch orphelins et raccourcis fantômes.
  - **Profil Utilisateur Complet** : inspection approfondie du profil Windows (Bureau, Documents, Téléchargements avec résolution OneDrive KFM / Windows localisé).
  - **Poste Complet** : revue de tous les lecteurs locaux fixes (`C:\`, `D:\`, …) avec garde-fous système stricts.
  - **Dossier Personnalisé** : analyse ciblée de n'importe quel répertoire ou lecteur.
- **Fichiers fantômes & orphelins** :
  - Parseur binaire **MS-SHLLINK (`.lnk`)** pur Python pour repérer les raccourcis cassés sans processus PowerShell/COM.
  - Téléchargements incomplets (`.crdownload`, `.part`, `.partial`, `.opdownload`), verrous Office `~$*`.
  - Fichiers `0 octet` (hors marqueurs de code `__init__.py`, `.gitkeep`…) & dossiers vides.
  - Prefetch orphelins & détection heuristique des résidus AppData d'applications désinstallées.
- **Traces navigateurs, Inutilisés, Doublons & Volumineux** :
  - Séparation sûre des catégories sensibles (historiques, cookies, sessions, `Windows.old`, gros fichiers) désélectionnées par défaut.
  - Fichiers dormants non consultés/modifiés depuis *N* jours & anciens installateurs.
  - **Doublons exacts** (taille + signature rapide + **SHA-256** complet, sans déclencher le téléchargement de placeholders cloud OneDrive).
- **Explorateur interactif haute performance (`ttk.Treeview` paginé)** :
  - Recherche en direct, filtres (catégorie, niveau de risque, taille), tri par colonne, cases à cocher individuelles, menu contextuel (`Ouvrir dans l'Explorateur`, `Copier le chemin`, `Ajouter aux exclusions`, `Supprimer`) et export **CSV / JSON**.
  - 4 modes de suppression : **Corbeille Windows** (réversible), **Suppression définitive**, **Broyeur 1 passe** ou **Broyeur DoD 3 passes**.

### 2. 💿 Analyseur d'espace disque visuel
- Répartition par type de fichier (Vidéos, Images, Audio, Archives, Documents, Programmes, Code, Autres).
- Arborescence interactive des dossiers triée par taille cumulée, pourcentage et nombre de fichiers.
- Classement exact **Top 200 des plus gros fichiers** avec ouverture directe dans l'Explorateur.

### 3. 🧩 Nettoyeur de Registre Windows (`winreg`)
- Détection des clés orphelines vérifiables sur disque : `Uninstall`, `App Paths`, `MuiCache`, `Run` morts, `SharedDLLs` et historiques MRU optionnels.
- **Sauvegarde `.reg` automatique** (UTF-16LE `Windows Registry Editor Version 5.00`) avant toute modification dans `%APPDATA%\PCMopping\backups\`.

### 4. 🧰 Outils Système Pro (6 onglets)
- **Démarrage** : entrées `HKCU`/`HKLM` `Run` (64 & 32 bits) et dossiers Démarrage avec état `StartupApproved` et bascule directe.
- **Programmes** : inventaire complet des logiciels installés (64-bit, 32-bit, utilisateur), lancement du désinstalleur ou purge d'entrée orpheline.
- **Extensions** : inspecteur d'extensions de navigateurs (Chrome, Edge, Brave, Opera, Vivaldi, Firefox).
- **Tâches** : gestionnaire des tâches planifiées Windows (`schtasks`).
- **Broyeur & Disque** : effacement sécurisé de fichiers/dossiers (1, 3 DoD ou 7 passes + obfuscation) et effaceur d'espace libre du disque.
- **Processus & DNS** : moniteur CPU/RAM en direct, arrêt sécurisé de processus, vidage du cache DNS (`ipconfig /flushdns`) et vidage de la Corbeille Windows.

### 5. 🖥️ Tableau de bord, Thème & Automatisation
- Bandeau matériel & système en temps réel (`get_system_specs()` : OS/Build, CPU, GPU/carte mère, RAM, uptime).
- Thème minimaliste monochrome **Sombre (`#09090B`)** / **Clair (`#FAFAFA`)** commutable à chaud dans Paramètres.
- Tâche planifiée Windows en 1 clic (`PCMopping_AutoClean` via `--auto-clean`), élévation UAC (`Relancer en Administrateur`), liste blanche persistante et historique dans `%APPDATA%\PCMopping\`.

### 6. 🤖 Conseiller de fichiers et second avis IA (facultatif)
- **Conseil local immédiat** : règles déterministes Python évaluant la catégorie détectée, le niveau de risque, l'extension, l'emplacement et l'ancienneté. Chaque résultat affiche un verdict parmi « À supprimer (sûr) », « Probablement inutile », « À vérifier » et « Important — Conserver », avec une explication.
- L'indice affiché sur 100 mesure la force des règles utilisées ; ce n'est **pas** une probabilité statistique ni un modèle entraîné. Le conseiller ne modifie jamais la sélection et ne supprime aucun fichier.
- **Second avis LLM à la demande** : optionnel dans Paramètres, via Ollama local ou une API OpenAI-compatible. Aucun modèle, `torch` ou `transformers` n'est embarqué dans l'exécutable ; Ollama et son modèle doivent être installés séparément.
- Avant chaque requête, PCMopping demande confirmation. Seules la catégorie, l'extension, la taille, l'ancienneté et le niveau de risque sont envoyés ; ni le nom, ni le chemin complet, ni le contenu du fichier ne sont transmis.
- Pour un fournisseur distant, utiliser une adresse **HTTPS** et définir la clé via la variable d'environnement indiquée dans Paramètres (par défaut `PCMOPPING_AI_API_KEY`). La valeur de la clé n'est jamais enregistrée dans `config.json` ni dans le dépôt. Un service distant implique toutefois l'envoi des métadonnées choisies.

---

## 🚀 Installation, Lancement & Compilation

### Lancer depuis Python
```bash
python -m pip install -r requirements.txt
python main.py
```
Ou double-cliquez sur `setup.bat`.

Il est également possible d'installer le package en mode éditable :
```bash
python -m pip install -e .
pcmopping
```

### Mode ligne de commande silencieux (`--auto-clean`)
Nettoie automatiquement et sans interface graphique uniquement les éléments sans risque (`risk == "low"`) détectés par le bilan rapide :
```bash
python main.py --auto-clean
```
*(Ou `PCMopping.exe --auto-clean` avec l'exécutable compilé, utilisé notamment par le Planificateur de tâches Windows `PCMopping_AutoClean`.)*

### Compiler l'exécutable autonome (`dist\PCMopping.exe`)
Double-cliquez sur `build.bat` (ou lancez `build.bat --nopause` en ligne de commande), ou exécutez :
```bash
python generate_icon.py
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
```

---

## 🧪 Tests automatisés

```bash
python tests/test_pcmopping.py
```

---

## 🏛️ Architecture du projet

```text
PCMopping/
├── main.py                         # Point d'entrée GUI, CLI --auto-clean & PyInstaller
├── pyproject.toml                  # Métadonnées PEP 621, dépendances, scripts, ruff & pytest
├── LICENSE                         # Licence MIT
├── README.md                       # Documentation du projet
├── requirements.txt                # Dépendances Python
├── generate_icon.py                # Générateur de l'icône monochrome assets/icon.ico
├── setup.bat                       # Création venv + installation dépendances + lancement
├── build.bat                       # Compilation optimisée PyInstaller -> dist\PCMopping.exe
├── .gitignore                      # Exclusions Git
├── assets/
│   └── icon.ico                    # Icône multi-résolution (16..256 px)
├── pcmopping/
│   ├── __init__.py                 # Métadonnées du package (__version__, __app_name__)
│   ├── core/
│   │   ├── __init__.py             # Exportations des modules cœur
│   │   ├── config.py               # Configuration JSON persistante & historique
│   │   ├── disk_analyzer.py        # Analyseur d'espace disque par dossiers, types & Top 200
│   │   ├── lnk_parser.py           # Parseur binaire MS-SHLLINK (.lnk) pur Python
│   │   ├── registry_cleaner.py     # Nettoyeur Registre winreg + sauvegarde .reg automatique
│   │   ├── scanner.py              # Moteur d'analyse 27 catégories & doublons SHA-256
│   │   └── system_tools.py         # Specs PC, Démarrage, Programmes, Extensions, Tâches, Broyeur, Wiper, Processus, DNS, UAC
│   └── ui/
│       ├── __init__.py             # Exportations de l'interface graphique
│       ├── app.py                  # Fenêtre principale, Tableau de bord, Analyse & Résultats
│       ├── theme.py                # Palette monochrome Sombre/Clair & styles ttk.Treeview
│       └── tools_pages.py          # Vues Disque, Registre, Outils Système (6 onglets), Paramètres & Historique
└── tests/
    └── test_pcmopping.py           # Suite de tests unitaires et UI (8 tests)
```
