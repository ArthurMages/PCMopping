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
  - Nettoyage avec **quarantaine PCMopping restaurable pendant 90 jours par défaut**, Corbeille Windows, suppression définitive ou broyage ; les options interdites par une politique locale ne sont pas proposées.

### 2. ♻️ Quarantaine & journal d'audit local
- Les éléments sont déplacés vers un dossier dédié sur le **même volume** : leur contenu n'est pas recopié et la restauration refuse tout écrasement d'un fichier créé depuis.
- La purge après expiration est automatique au lancement ; l'utilisateur peut restaurer ou supprimer explicitement un élément avant cette échéance.
- Les opérations de nettoyage, de quarantaine, de restauration, de purge, de registre et d'effacement sont inscrites dans un journal JSONL local. Les chemins complets sont conservés pour permettre une revue ; le contenu des fichiers n'est jamais journalisé et aucune donnée n'est envoyée sur le réseau.
- La rétention de la quarantaine et du journal est réglable entre 1 et 365 jours ; la valeur initiale est de 90 jours.

### 3. 💿 Analyseur d'espace disque visuel
- Répartition par type de fichier (Vidéos, Images, Audio, Archives, Documents, Programmes, Code, Autres).
- Arborescence interactive des dossiers triée par taille cumulée, pourcentage et nombre de fichiers.
- Classement exact **Top 200 des plus gros fichiers** avec ouverture directe dans l'Explorateur.

### 4. 🧩 Nettoyeur de Registre Windows (`winreg`)
- Détection des clés orphelines vérifiables sur disque : `Uninstall`, `App Paths`, `MuiCache`, `Run` morts, `SharedDLLs` et historiques MRU optionnels.
- **Sauvegarde `.reg` automatique** (UTF-16LE `Windows Registry Editor Version 5.00`) avant toute modification dans `%APPDATA%\PCMopping\backups\`.

### 5. 🧰 Outils Système (6 onglets)
- **Démarrage** : entrées `HKCU`/`HKLM` `Run` (64 & 32 bits) et dossiers Démarrage avec état `StartupApproved` et bascule directe.
- **Programmes** : inventaire complet des logiciels installés (64-bit, 32-bit, utilisateur), lancement du désinstalleur ou purge d'entrée orpheline.
- **Extensions** : inspecteur d'extensions de navigateurs (Chrome, Edge, Brave, Opera, Vivaldi, Firefox).
- **Tâches** : gestionnaire des tâches planifiées Windows (`schtasks`).
- **Broyeur & Disque** : effacement sécurisé de fichiers/dossiers (1, 3 DoD ou 7 passes + obfuscation) et effaceur d'espace libre du disque.
- **Processus & DNS** : moniteur CPU/RAM en direct, arrêt sécurisé de processus, vidage du cache DNS (`ipconfig /flushdns`) et vidage de la Corbeille Windows.

### 6. 🖥️ Tableau de bord, Thème & Automatisation
- Bandeau matériel & système en temps réel (`get_system_specs()` : OS/Build, CPU, GPU/carte mère, RAM, uptime).
- Thème minimaliste monochrome **Sombre (`#09090B`)** / **Clair (`#FAFAFA`)** commutable à chaud depuis le menu latéral ou dans Paramètres.
- Tâche planifiée Windows en 1 clic (`PCMopping_AutoClean` via `--auto-clean`), élévation UAC (`Relancer en Administrateur`), liste blanche persistante et historique dans `%APPDATA%\PCMopping\`.

### 7. 🤖 Conseiller local de fichiers (100 % hors ligne)
- **Conseil immédiat et explicable** : règles Python évaluant la catégorie détectée, le niveau de risque, l'extension, l'emplacement et l'ancienneté. Chaque résultat affiche un verdict parmi « À supprimer (sûr) », « Probablement inutile », « À vérifier » et « Important — Conserver », avec une explication.
- L'indice affiché sur 100 mesure la force des règles utilisées ; ce n'est **pas** une probabilité statistique ni un modèle entraîné. Le conseiller ne modifie jamais la sélection et ne supprime aucun fichier.
- Aucun LLM, service réseau, Ollama, `torch` ou `transformers` n'est utilisé ou embarqué.

### Sécurité et limites
- Les préférences système optionnelles (lecture seule sous `HKLM\Software\Policies\PCMopping`) restent respectées si présentes, sans jamais bloquer l'utilisation sur un poste personnel. Les journaux d'audit et la quarantaine restent accessibles librement à tous les utilisateurs.
- Le broyage par réécriture n'offre pas de garantie d'effacement sur les SSD, les supports à mémoire flash, les systèmes de fichiers à copie sur écriture, les fichiers cloud ou les sauvegardes. PCMopping refuse de broyer directement un fichier doté de plusieurs liens physiques. Pour les données sensibles, utilisez le chiffrement du volume et les procédures d'effacement du fabricant.
- Les journaux sont locaux et consultables dans **Historique** ; ils ne sont pas protégés contre un administrateur local ou un utilisateur ayant accès au profil Windows. Ils ne constituent pas une preuve inviolable.

---

## 🚀 Installation, lancement & compilation

### Installer l'application Windows (recommandé)
1. Ouvrez la page [Dernière version de PCMopping](https://github.com/ArthurMages/PCMopping/releases/latest).
2. Téléchargez `PCMopping-Setup-<version>.exe` et lancez-le : l'assistant Python permet de choisir le dossier d'installation local ainsi que les raccourcis (Bureau et Menu Démarrer), sans compte ni prérequis externe.
3. Choisissez le dossier d'installation et, si vous le souhaitez, les raccourcis Bureau et menu Démarrer. L'installation par utilisateur est sélectionnée par défaut ; l'assistant propose aussi l'installation pour tous les utilisateurs si les droits administrateur sont disponibles.

Python n'a pas besoin d'être installé sur le PC cible. PCMopping peut ensuite être lancé depuis ses raccourcis et désinstallé dans les paramètres Windows. L'installeur n'étant pas signé numériquement, Windows SmartScreen peut afficher un avertissement.

L'installateur copie l'application autonome en local et ajoute l'entrée **Désinstaller PCMopping** (Apps & Fonctionnalités Windows ou `--uninstall`). La signature numérique n'est pas incluse : elle nécessite un certificat de signature de code appartenant à l'éditeur.

### Lancer depuis les sources (développement)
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

### Compiler l'installateur Windows
Exécutez simplement `build.bat` (100 % Python + PyInstaller, aucune dépendance externe). Le setup généré est `dist\installer\PCMopping-Setup-<version>.exe` et l'application locale compilée se trouve dans `dist\app\PCMopping\PCMopping.exe`. GitHub Actions compile ce même installateur lors d'une publication de version.

---

## 🧪 Tests automatisés

```bash
python tests/test_pcmopping.py
```

---

## 🏛️ Architecture du projet

```text
PCMopping/
├── main.py                         # Point d'entrée GUI, --auto-clean & --uninstall
├── setup_main.py                   # Point d'entrée de l'installateur graphique Windows
├── pyproject.toml                  # Métadonnées PEP 621, dépendances, scripts, ruff & pytest
├── LICENSE                         # Licence MIT
├── README.md                       # Documentation du projet
├── requirements.txt                # Dépendances Python
├── generate_icon.py                # Générateur de l'icône monochrome assets/icon.ico
├── setup.bat                       # Création venv + installation dépendances + lancement
├── build.bat                       # Compilation pur Python + PyInstaller (app & Setup .exe)
├── .gitignore                      # Exclusions Git
├── installer/
│   └── pack_payload.py             # Compression de l'application locale en payload.zip embarqué
├── .github/
│   └── workflows/
│       └── release.yml             # Compilation Windows et publication du setup sur GitHub Releases
├── assets/
│   └── icon.ico                    # Icône multi-résolution (16..256 px)
├── pcmopping/
│   ├── __init__.py                 # Métadonnées du package (__version__, __app_name__)
│   ├── core/
│   │   ├── __init__.py             # Exportations des modules cœur
│   │   ├── ai_advisor.py           # Conseiller local explicable, entièrement hors ligne
│   │   ├── audit.py                # Journal d'audit local à rétention limitée
│   │   ├── cleanup.py              # Nettoyage commun avec vérification des politiques et audit
│   │   ├── config.py               # Configuration JSON persistante & historique
│   │   ├── disk_analyzer.py        # Analyseur d'espace disque par dossiers, types & Top 200
│   │   ├── enterprise_policy.py    # Lecture des stratégies machine Windows (facultatives)
│   │   ├── installer_ops.py        # Installation/désinstallation locale sécurisée & validation chemins
│   │   ├── lnk_parser.py           # Parseur binaire MS-SHLLINK (.lnk) pur Python
│   │   ├── quarantine.py           # Quarantaine locale, restauration et purge par rétention
│   │   ├── registry_cleaner.py     # Nettoyeur Registre winreg + sauvegarde .reg automatique
│   │   ├── scanner.py              # Moteur d'analyse 27 catégories & doublons SHA-256
│   │   ├── shortcuts.py            # Générateur pur Python de raccourcis .lnk Bureau/Menu Démarrer
│   │   └── system_tools.py         # Specs PC, Démarrage, Programmes, Extensions, Tâches, Broyeur, Wiper, Processus, DNS, UAC
│   └── ui/
│       ├── __init__.py             # Exportations de l'interface graphique
│       ├── app.py                  # Fenêtre principale, Tableau de bord, Analyse & Résultats
│       ├── setup_wizard.py         # Installateur & désinstallateur graphiques minimalistes Jour/Nuit
│       ├── theme.py                # Palette monochrome Sombre/Clair & styles ttk.Treeview
│       └── tools_pages.py          # Vues Disque, Registre, Outils Système (6 onglets), Paramètres & Historique
└── tests/
    └── test_pcmopping.py           # Suite de tests unitaires et UI
```
