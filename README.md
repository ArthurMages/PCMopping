# 🧹 PCMopping

**PCMopping** est un utilitaire Windows d'inspection et de nettoyage de fichiers développé en **Python uniquement** (CustomTkinter, psutil, send2trash, Pillow, PyInstaller). Il permet de scanner tout un poste ou des répertoires ciblés, d'examiner **tous les fichiers détectés** (fantômes, inutilisés, temporaires, doublons, gros fichiers, caches), de les filtrer/trier/inspecter, puis de supprimer exactement ceux que vous souhaitez.

PCMopping se concentre sur l'analyse et le nettoyage de fichiers : il ne prétend pas reproduire l'intégralité de CCleaner (par exemple, nettoyage du registre ou désinstallation de logiciels). Un scan ne supprime rien. Les détections « inutilisées » reposent sur les dates de métadonnées et ne prouvent pas qu'un fichier n'est plus utile. Vérifiez chaque sélection avant nettoyage ; l'envoi vers la Corbeille est recommandé.

---

## ✨ Fonctionnalités principales

- **4 modes d'analyse** :
  - ⚡ **Analyse Rapide (Système & Caches)** : `%TEMP%`, `Windows\Temp`, `INetCache`, caches navigateurs (Chrome, Edge, Brave, Vivaldi, Opera, Firefox — **tous profils**), journaux `.log`/`.etl`, crash dumps, miniatures, caches paquets (`pip`, `uv`, `npm`, `yarn`, `pnpm`, `NuGet`), Prefetch, Windows Update, raccourcis fantômes.
  - 👤 **Profil Utilisateur Complet** : revue complète du profil utilisateur (fantômes, dormants, doublons, gros fichiers, dossiers vides).
  - 🖥️ **Analyse Complète du Poste** : parcours de tous les lecteurs locaux (`C:\`, `D:\`, …) avec garde-fous Windows stricts.
  - 📂 **Dossier Personnalisé** : inspection ciblée de n'importe quel répertoire ou disque.
- **Détection des fichiers fantômes & inutilisés** :
  - 👻 **Raccourcis fantômes (`.lnk`)** : parseur binaire pur Python vérifiant si la cible locale existe encore.
  - 👻 **Téléchargements incomplets & verrous** : `.crdownload`, `.part`, `.partial`, `~$*`.
  - 📄 **Fichiers vides (0 octet)** & 📁 **Dossiers vides** (hors marqueurs légitimes comme `__init__.py` ou `.gitkeep`).
  - 🕸️ **Fichiers inutilisés** : fichiers dormants non modifiés/consultés depuis N jours (seuil configurable).
  - 👯 **Doublons exacts** : groupement par taille + empreinte rapide + SHA-256 complet (sans télécharger les placeholders cloud OneDrive).
  - 🐘 **Gros fichiers oubliés** : revue des fichiers dépassant le seuil défini.
- **Explorateur interactif haute performance** :
  - Affichage paginé de **tous** les fichiers détectés (sans limite arbitraire), tri par colonne, recherche instantanée, filtres par catégorie / risque / taille.
  - Sélection **individuelle** par case à cocher (`☑` / `☐`), menu contextuel (ouvrir dans l'Explorateur, copier le chemin, ajouter à la liste blanche, supprimer).
  - Export **CSV** et **JSON** du rapport d'audit.
- **Sécurité & Traçabilité** :
  - Garde-fous contre la suppression dans `System32`, `WinSxS`, `Program Files`, dépôts `.git`, jonctions NTFS.
  - Envoi vers la **Corbeille Windows** par défaut (`send2trash`) ou suppression définitive.
  - Liste blanche persistante & historique des nettoyages (`%APPDATA%\PCMopping\config.json`).
  - Vidage rapide de la Corbeille Windows intégré.

---

## 🚀 Lancement & Compilation en `.exe`

### Lancer depuis Python
```bash
python -m pip install -r requirements.txt
python main.py
```
Ou double-cliquez sur `setup.bat`.

### Compiler l'exécutable autonome (`dist\PCMopping.exe`)
Double-cliquez sur `build.bat` ou exécutez :
```bash
python generate_icon.py
python -m PyInstaller --noconfirm --onefile --windowed --name "PCMopping" --icon "assets\icon.ico" --add-data "assets\icon.ico;assets" --hidden-import=customtkinter --hidden-import=psutil --hidden-import=send2trash --hidden-import=darkdetect --hidden-import=PIL --collect-all=customtkinter main.py
```

---

## 🏛️ Architecture

```
PCMopping/
├── main.py             # Point d'entrée (DPI awareness + lancement UI)
├── app.py              # Interface CustomTkinter + Explorateur Treeview + Dialogues
├── scanner.py          # Moteur d'analyse multi-modes & détecteur SHA-256
├── lnk_parser.py       # Parseur binaire MS-SHLLINK (.lnk) pur Python
├── config.py           # Préférences, seuils, exclusions et historique JSON
├── theme.py            # Thème sombre et styles ttk.Treeview
├── generate_icon.py    # Génération de assets/icon.ico
├── assets/icon.ico     # Icône de l'application et de l'exécutable
├── tests/              # Tests unitaires automatisés
├── requirements.txt    # Dépendances Python
├── setup.bat           # Installation venv + lancement
└── build.bat           # Compilation PyInstaller -> dist\PCMopping.exe
```
