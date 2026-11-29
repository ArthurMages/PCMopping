<div align="center">
  <img src="assets/icon.png" alt="Logo PCMopping" width="88" height="88" />
  <h1>PCMopping</h1>
  <p>
    <strong>Suite minimaliste de nettoyage, d'inspection et de maintenance Windows — 100 % Python, locale et sans télémétrie.</strong>
  </p>

  <p>
    <a href="https://github.com/ArthurMages/PCMopping/actions/workflows/ci.yml">
      <img src="https://github.com/ArthurMages/PCMopping/actions/workflows/ci.yml/badge.svg" alt="CI" />
    </a>
    <a href="https://github.com/ArthurMages/PCMopping/releases/latest">
      <img src="https://img.shields.io/github/v/release/ArthurMages/PCMopping?color=18181B&label=Version" alt="Dernière version" />
    </a>
    <img src="https://img.shields.io/badge/Plateforme-Windows%2010%20%2F%2011-18181B" alt="Windows 10 / 11" />
    <img src="https://img.shields.io/badge/Python-3.10%2B-18181B" alt="Python 3.10+" />
    <a href="LICENSE">
      <img src="https://img.shields.io/github/license/ArthurMages/PCMopping?color=18181B" alt="Licence MIT" />
    </a>
  </p>

  <p>
    <a href="https://github.com/ArthurMages/PCMopping/releases/latest"><strong>Télécharger l'installateur (.exe)</strong></a>
    &nbsp;&middot;&nbsp;
    <a href="#aperçu-visuel">Aperçu</a>
    &nbsp;&middot;&nbsp;
    <a href="#fonctionnalités">Fonctionnalités</a>
    &nbsp;&middot;&nbsp;
    <a href="#installation--lancement">Installation</a>
    &nbsp;&middot;&nbsp;
    <a href="CHANGELOG.md">Changelog</a>
    &nbsp;&middot;&nbsp;
    <a href="SECURITY.md">Sécurité</a>
    &nbsp;&middot;&nbsp;
    <a href="CONTRIBUTING.md">Contribuer</a>
  </p>
</div>

---

**PCMopping** est un outil Windows développé en **Python** (`CustomTkinter`, `psutil`, `send2trash`, `Pillow`, `darkdetect`, `winreg`, `ctypes`, `PyInstaller`) doté d'une interface monochrome (**Mode Nuit `#09090B`** / **Mode Jour `#FAFAFA`**).

Pensée pour le grand public comme pour les utilisateurs avancés, l'application inspecte un poste Windows sur **27 catégories**, identifie les doublons exacts et fichiers fantômes sans dépendre de PowerShell ni de services cloud, analyse l'espace disque et le Registre Windows avec sauvegarde `.reg`, pilote les outils système courants et embarque son propre installateur/désinstallateur graphique en Python.

---

## Aperçu visuel

<table>
  <tr>
    <td align="center" width="50%">
      <strong>Tableau de bord — Mode Nuit</strong><br />
      <img src="docs/screenshots/dashboard-dark.png" alt="PCMopping Tableau de bord Mode Nuit" />
    </td>
    <td align="center" width="50%">
      <strong>Tableau de bord — Mode Jour</strong><br />
      <img src="docs/screenshots/dashboard-light.png" alt="PCMopping Tableau de bord Mode Jour" />
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <strong>Explorateur &amp; Conseiller local</strong><br />
      <img src="docs/screenshots/explorer-dark.png" alt="Explorateur des fichiers détectés et Conseiller local" />
    </td>
    <td align="center" width="50%">
      <strong>Installateur Windows dédié</strong><br />
      <img src="docs/screenshots/setup-dark.png" alt="Installateur graphique PCMopping" />
    </td>
  </tr>
</table>

---

## Points clés

| Principe | Mise en œuvre concrète |
| :--- | :--- |
| **100 % local & sans télémétrie** | Aucune requête réseau envoyée par l'application, conseiller heuristique hors ligne, audit JSONL stocké localement. |
| **Sûr par défaut** | Catégories sensibles décochées par défaut, garde-fous anti-faux positifs (fichiers récents, projets, jeux, clés, dernière copie d'un doublon), Corbeille ou Quarantaine restaurable, sauvegarde `.reg` UTF-16LE. |
| **Fluide** | Analyses, lectures disque/Corbeille et chargements lourds en arrière-plan ; tableaux paginés et remplis par lots, même avec des centaines de milliers de résultats. |
| **Installation moderne & libre** | Installateur `.exe` pur Python demandant le dossier cible et les raccourcis Bureau / Menu Démarrer. |
| **Protection système** | Parseur binaire `.lnk` (MS-SHLLINK), garde anti-placeholders OneDrive, blocage des jonctions NTFS et export CSV protégé. |

---

## Fonctionnalités

### 1. Nettoyeur PC & Explorateur de fichiers (27 catégories)
- **4 modes d'analyse** :
  - **Bilan Rapide** : fichiers temporaires, caches navigateurs (**Edge, Chrome, Brave, Opera, Vivaldi, Firefox** — tous profils détectés), caches d'applications (**Discord, VS Code, Slack, Teams, Spotify, Steam, Epic, GPU**), caches Store/Xbox/UWP, journaux (`.log`, `.etl`), crash dumps (`.dmp`, `.mdmp`, WER), caches paquets & dev (`pip`, `uv`, `npm`, `NuGet`, `Composer`, `__pycache__`, `.pytest_cache`), Delivery Optimization, Prefetch orphelins et raccourcis fantômes.
  - **Profil Utilisateur Complet** : inspection approfondie du profil Windows (Bureau, Documents, Téléchargements avec prise en charge OneDrive KFM et dossiers Windows localisés).
  - **Poste Complet** : revue des lecteurs locaux (`C:\`, `D:\`, …) avec exclusion des répertoires critiques système ; les lecteurs réseau et CD-ROM ne sont jamais parcourus.
  - **Dossier Personnalisé** : analyse ciblée de n'importe quel répertoire ou lecteur choisi.
- **Détection des fichiers fantômes, inutilisés et volumineux** :
  - Parseur binaire **MS-SHLLINK (`.lnk`)** pur Python pour repérer les raccourcis cassés sans lancer PowerShell ni COM.
  - Téléchargements incomplets (`.crdownload`, `.part`, `.partial`, `.opdownload`), verrous Office (`~$*`), fichiers `0 octet` (hors marqueurs de code `__init__.py`, `.gitkeep`…) et dossiers vides.
  - Prefetch orphelins et détection heuristique des résidus potentiels dans `AppData` (`app_remnants`).
  - Fichiers inutilisés depuis *N* jours, anciens installateurs et **doublons exacts** (taille + pré-signature + **SHA-256** complet, en ignorant les placeholders cloud OneDrive sans déclencher leur téléchargement).
  - Les catégories sensibles (`browser_history`, `browser_cookies`, `browser_sessions`, `unused_files`, `large_files`, `duplicate_files`, `backup_files`, `windows_old`, `app_remnants`…) restent **désélectionnées par défaut**.
- **Garde-fous anti-faux positifs** :
  - Fichiers temporaires, journaux et dumps de moins de **24 h** ignorés (date de création comprise, pour ne pas casser un installateur en cours) ; téléchargements incomplets proposés seulement après **7 jours** (torrents ou téléchargements en pause).
  - **Projets de développement** (`.git`, `pyproject.toml`, `package.json`, `.sln`…) et **dossiers d'applications** (présence de `.exe`/`.dll`, jeux sur `D:\`, logiciels portables) : ni fichiers vides, ni dossiers vides, ni journaux, ni « inutilisés » n'y sont proposés.
  - Sauvegardes `.bak`/`.old`/`.orig` proposées **uniquement si l'original existe à côté** ; `.sav`/`.save` (sauvegardes de jeux, données SPSS) ne sont jamais ciblés.
  - Clés et secrets (`.key`, `.pem`, `.kdbx`, `.ovpn`, `wallet.dat`, `.env*`, `id_rsa`…) et fichiers marqueurs vides (`.lock`, `.pid`, `portable.ini`…) jamais proposés.
  - **Doublons** : un doublon n'est supprimé que si son original reste présent et identique ; s'il est lui-même sélectionné, la dernière copie est conservée.
  - Résidus `AppData` écartés dès qu'un fichier du dossier a été modifié depuis 60 jours ou qu'il contient des sauvegardes de jeu ; bibliothèques Steam secondaires et jeux Epic reconnus comme installés.
  - Raccourcis vers un disque verrouillé (BitLocker), en veille, réseau ou amovible jamais considérés comme fantômes.
- **Explorateur interactif (`ttk.Treeview` paginé)** :
  - Recherche temps réel, filtres par catégorie, niveau de risque ou taille minimale, tri par colonne, cases à cocher individuelles, menu contextuel (`Ouvrir dans l'Explorateur`, `Copier le chemin`, `Ajouter aux exclusions`, `Supprimer`) et export **CSV** (neutralisé contre l'injection de formules) / **JSON**.
  - Modes de nettoyage au choix : **Corbeille Windows** (sélectionnée par défaut lorsque disponible), **Quarantaine PCMopping** (restaurable, rétention de 90 jours par défaut), suppression définitive standard ou broyage (1 ou 3 passes).

### 2. Conseiller local hors ligne
- Calcule instantanément et sans accès réseau une recommandation explicable à partir des métadonnées locales (catégorie, niveau de risque, extension, chemin, ancienneté).
- Affiche l'un des quatre verdicts : `À supprimer (sûr)`, `Probablement inutile`, `À vérifier` ou `Important — Conserver`, avec un indice heuristique sur 100 et une justification détaillée.
- Protège explicitement les fichiers sensibles et d'environnement (`.env`, clés privées, bases, documents, médias, archives, code source).
- Dans vos dossiers personnels, un fichier vide, temporaire, journal ou sauvegarde jugé `Important — Conserver` n'est **pas coché par défaut** (ni traité par `--auto-clean`) ; le bouton **Sans risque** applique la même règle.

### 3. Quarantaine, Historique & Journal d'audit local
- **Quarantaine** : déplacement sur le **même volume** sans recopie inutile ; la restauration remet le fichier à son chemin d'origine en refusant d'écraser un fichier créé entre-temps. Purge automatique des éléments expirés au démarrage (1 à 365 jours, 90 jours par défaut).
- **Journal d'audit** : enregistre localement au format JSONL les opérations (nettoyage, quarantaine, restauration, purge, registre, broyage) dans `%LOCALAPPDATA%\PCMopping\Audit\`.

### 4. Analyseur d'espace disque visuel
- Répartition par types de fichiers (`Vidéos`, `Images`, `Audio`, `Archives`, `Documents`, `Programmes`, `Code`, `Autres`).
- Arborescence interactive des dossiers triée par taille cumulée, pourcentage et nombre de fichiers.
- Classement exact **Top 200 des plus gros fichiers** avec ouverture directe dans l'Explorateur Windows.

### 5. Nettoyeur de Registre Windows (`winreg`)
- Inspecte les entrées orphelines vérifiables sur disque (`Uninstall`, `App Paths`, `MuiCache`, entrées `Run` mortes, `SharedDLLs`, et historiques MRU en option).
- Génère automatiquement une **sauvegarde `.reg` restaurable** (UTF-16LE `Windows Registry Editor Version 5.00`) dans `%APPDATA%\PCMopping\backups\` avant toute suppression.

### 6. Outils Système (6 onglets) & Automatisation
- **Démarrage** : gestion des entrées `HKCU`/`HKLM` `Run` (32 & 64 bits) et dossiers Démarrage avec état `StartupApproved` et activation/désactivation.
- **Programmes** : inventaire des applications installées (32-bit, 64-bit, utilisateur), lancement du désinstalleur ou nettoyage des entrées orphelines.
- **Extensions** : inventaire des extensions navigateurs (Chrome, Edge, Brave, Opera, Vivaldi, Firefox).
- **Tâches** : consultation et activation/désactivation des tâches planifiées Windows (`schtasks`).
- **Broyeur & Disque** : broyage sécurisé de fichiers/dossiers (1, 3 passes DoD 5220.22-M ou 7 passes, obfuscation de nom, refus des jonctions NTFS / liens multiples) et nettoyeur d'espace libre (réserve de 256 Mo préservée).
- **Processus & DNS** : suivi CPU/RAM en direct, arrêt contrôlé de processus non critiques, vidage du cache DNS (`ipconfig /flushdns`) et vidage de la Corbeille Windows.
- **Tableau de bord & Automatisation** : informations matérielles (OS/Build, CPU, GPU/carte mère, RAM, uptime, disques), bascule **Mode Jour / Nuit**, élévation UAC (`Relancer en Admin`) et tâche hebdomadaire optionnelle `PCMopping_AutoClean` (`--auto-clean`).

> [!NOTE]
> **Sécurité et limites connues** : les préférences optionnelles sous `HKLM\Software\Policies\PCMopping` sont lues si présentes sans brider l'usage standard sur un poste personnel. Comme pour tout outil logiciel, la réécriture multi-passes ne garantit pas l'effacement physique sur SSD (*wear leveling*), supports flash ou clichés instantanés (utilisez le chiffrement de volume pour les secrets critiques), et le journal d'audit JSONL local reste accessible dans le profil Windows.

---

## Installation & Lancement

### Installer l'application Windows (recommandé)
1. Téléchargez **`PCMopping-Setup-<version>.exe`** depuis la [dernière release GitHub](https://github.com/ArthurMages/PCMopping/releases/latest).
2. Exécutez l'installateur graphique :
   - Choisissez le **dossier d'installation local** (par défaut `%LOCALAPPDATA%\Programs\PCMopping`, modifiable via **Parcourir…**).
   - Cochez ou décochez la création du **raccourci sur le Bureau** et dans le **Menu Démarrer**.
3. Cliquez sur **Installer**, puis sur **Terminer** (avec option de lancement immédiat).

Python n'est pas nécessaire sur l'ordinateur cible. La désinstallation propre s'effectue depuis *Applications installées* de Windows, via le raccourci **Désinstaller PCMopping** ou avec `PCMopping.exe --uninstall`.

> [!TIP]
> L'installateur n'est pas signé par un certificat éditeur payant : Microsoft Defender SmartScreen peut afficher un avertissement au premier lancement (*Informations complémentaires* → *Exécuter quand même*). Chaque release publie un fichier `SHA256SUMS.txt` pour vérifier que le fichier téléchargé est intact :
>
> ```powershell
> Get-FileHash .\PCMopping-Setup-<version>.exe -Algorithm SHA256
> ```
>
> L'empreinte affichée doit être identique à celle de `SHA256SUMS.txt`. Détails dans [SECURITY.md](SECURITY.md).

### Premiers pas
1. **Tableau de bord** → **Bilan Rapide** (ou *Analyser le poste* pour choisir un autre mode).
2. **Fichiers détectés** : seuls les éléments sûrs sont cochés d'office. Lisez la colonne **Conseil local**, filtrez par catégorie ou risque, et ajoutez ce que vous voulez garder aux **exclusions** (clic droit).
3. **Supprimer la sélection** → choisissez **Corbeille** ou **Quarantaine** pour pouvoir revenir en arrière.
4. Un doute après coup ? La page **Quarantaine** restaure un élément à son emplacement d'origine.

### Lancer depuis les sources (développement)

```powershell
python -m pip install -r requirements.txt
python main.py
```

Ou utilisez `setup.bat`, ou installez le package en mode éditable :

```powershell
python -m pip install -e ".[dev,build]"
pcmopping
```

### Options en ligne de commande
- `PCMopping.exe --auto-clean` *(ou `python main.py --auto-clean`)* : nettoyage rapide silencieux des seuls éléments à risque faible **cochés par défaut** (jamais ceux jugés importants par le conseiller local), envoyés à la Corbeille si possible.
- `PCMopping.exe --auto-clean --path "C:\Chemin\Cible"` : nettoyage automatique ciblé sur un dossier précis.
- `PCMopping.exe --uninstall` *(optionnellement `--silent`)* : lance l'assistant de désinstallation locale.

---

## Compilation & Tests automatisés

Exécutez `build.bat` pour vérifier l'interpréteur Python (`--check-env`), compiler l'application (`dist\app\PCMopping\PCMopping.exe`), générer l'installateur (`dist\installer\PCMopping-Setup-<version>.exe`) et contrôler les archives (`--verify-exe`).

```powershell
# 1. Linter Ruff
ruff check .

# 2. Suite de tests unitaires et UI
python tests/test_pcmopping.py

# 3. Compilation des exécutables Windows
cmd /c build.bat --nopause

# 4. Suite de tests end-to-end sur les binaires compilés dans dist/
python tests/test_e2e_executables.py
```

---

## Architecture du projet

<details>
<summary>Afficher l'arborescence complète du dépôt</summary>

```text
PCMopping/
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   ├── bug_report.yml          # Formulaire de signalement de bug
│   │   ├── config.yml              # Redirection sécurité vers Advisories
│   │   └── feature_request.yml     # Formulaire de proposition d'évolution
│   ├── PULL_REQUEST_TEMPLATE.md    # Checklist des Pull Requests
│   ├── dependabot.yml              # Mises à jour hebdomadaires pip & Actions
│   └── workflows/
│       ├── ci.yml                  # CI : Ruff, tests unitaires, build.bat & tests E2E
│       └── release.yml             # CD sur tags v* : build, E2E, SHA256SUMS & Release
├── assets/
│   ├── icon.ico                    # Icône applicative multi-résolution (16..256 px)
│   └── icon.png                    # Logo PNG 256×256 pour la documentation
├── docs/
│   └── screenshots/                # Captures d'écran de l'application (Nuit/Jour/Setup)
├── installer/
│   └── pack_payload.py             # Archive payload.zip, contrôle --check-env & --verify-exe
├── pcmopping/
│   ├── __init__.py                 # Version et métadonnées (__version__, __app_name__)
│   ├── core/
│   │   ├── __init__.py             # API publique des modules cœur
│   │   ├── ai_advisor.py           # Conseiller local explicable (100 % hors ligne)
│   │   ├── audit.py                # Journal d'audit JSONL local à rétention configurable
│   │   ├── cleanup.py              # Orchestration commune du nettoyage
│   │   ├── config.py               # Configuration JSON atomique & historique
│   │   ├── disk_analyzer.py        # Analyseur d'espace disque (types, arborescence, Top 200)
│   │   ├── enterprise_policy.py    # Lecture optionnelle HKLM\Software\Policies\PCMopping
│   │   ├── installer_ops.py        # Extraction Zip-Slip-safe, raccourcis & désinstallation
│   │   ├── lnk_parser.py           # Parseur binaire MS-SHLLINK (.lnk) pur Python
│   │   ├── quarantine.py           # Quarantaine sur même volume, restauration & expiration
│   │   ├── registry_cleaner.py     # Scan/nettoyage Registre winreg + sauvegarde .reg UTF-16LE
│   │   ├── scanner.py              # Moteur 27 catégories, doublons SHA-256 & garde cloud
│   │   ├── shortcuts.py            # Générateur MS-SHLLINK (.lnk) pour Bureau & Menu Démarrer
│   │   └── system_tools.py         # Specs PC, Démarrage, Programmes, Extensions, Tâches, Broyeur, Wiper, Processus, DNS, UAC
│   └── ui/
│       ├── __init__.py             # API publique UI et initialisation sûre des flux stdio
│       ├── app.py                  # Fenêtre principale, Tableau de bord, Analyse & Résultats
│       ├── setup_wizard.py         # Assistants d'installation & de désinstallation (Jour/Nuit)
│       ├── theme.py                # Palettes monochromes Sombre/Clair & styles ttk.Treeview
│       └── tools_pages.py          # Vues Disque, Registre, Outils (6 onglets), Quarantaine, Paramètres & Historique
├── tests/
│   ├── test_pcmopping.py           # Suite de tests unitaires et UI
│   └── test_e2e_executables.py     # Tests end-to-end sur PCMopping.exe & PCMopping-Setup-<version>.exe
├── .editorconfig                   # Conventions d'encodage, fins de ligne et indentation
├── .gitattributes                  # Normalisation LF/CRLF et fichiers binaires
├── .gitignore                      # Exclusions Git
├── build.bat                       # Compilation PyInstaller + vérifications binaires
├── CHANGELOG.md                    # Historique détaillé des versions
├── CODE_OF_CONDUCT.md              # Code de conduite de la communauté
├── CONTRIBUTING.md                 # Guide de contribution et vérifications locales
├── generate_icon.py                # Générateur de assets/icon.ico et assets/icon.png
├── LICENSE                         # Licence MIT
├── main.py                         # Point d'entrée principal (GUI, --auto-clean, --uninstall)
├── pyproject.toml                  # Métadonnées PEP 621, dépendances, ruff & pytest
├── README.md                       # Documentation principale
├── requirements.txt                # Dépendances Python
├── SECURITY.md                     # Politique de sécurité et signalement privé
├── setup.bat                       # Création venv, installation des dépendances & lancement
└── setup_main.py                   # Point d'entrée de l'installateur graphique Windows
```

</details>

---

## Contribuer & Licence

- Consultez [CONTRIBUTING.md](CONTRIBUTING.md) avant d'ouvrir une Pull Request et suivez le [Code de conduite](CODE_OF_CONDUCT.md).
- Signalez toute faille de sécurité de manière responsable selon [SECURITY.md](SECURITY.md).
- Suivez l'évolution des versions dans [CHANGELOG.md](CHANGELOG.md).
- Distribué sous [Licence MIT](LICENSE).
