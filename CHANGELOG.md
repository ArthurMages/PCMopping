# Historique des versions (Changelog)

Toutes les évolutions notables de **PCMopping** sont documentées dans ce fichier, selon le format [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et la gestion de version [SemVer](https://semver.org/lang/fr/).

---

## [À venir]

### Documentation
- README : section « Premiers pas », vérification de l'empreinte SHA-256 de l'installateur, description précise de `--auto-clean` et des garde-fous dans les points clés.

---

## [1.1.5] — 2026-11-29

### Sécurité des données (faux positifs)
- Fichiers temporaires (zones `Temp` comprises), journaux, dumps et fichiers vides de moins de 24 h ignorés ; l'âge tient compte de la date de création pour protéger les installateurs qui extraient des archives dans `%TEMP%`.
- Téléchargements incomplets (`.part`, `.!ut`, `.crdownload`…) proposés seulement après 7 jours ; verrous Office limités aux vrais fichiers `~$` de quelques octets.
- Détection des projets de développement et des dossiers d'applications (portables, jeux sur d'autres disques) : leur contenu n'est plus proposé comme vide, journal, temporaire ou inutilisé.
- `.sav` / `.save` retirés des sauvegardes résiduelles (sauvegardes de jeux, données SPSS) ; `.bak`, `.old`, `.orig` proposés seulement si l'original est présent.
- Nouvelle liste de fichiers sensibles jamais proposés (clés, certificats, portefeuilles, `.env*`, profils de mots de passe) et de fichiers marqueurs vides (`.lock`, `.pid`, `portable.ini`…).
- Doublons : refus de supprimer la dernière copie (original absent, modifié ou lui-même sélectionné), dans l'interface comme en `--auto-clean`.
- Résidus `AppData` : prise en compte de l'activité récente dans tout le sous-dossier, des sauvegardes de jeux et des bibliothèques Steam/Epic.
- Raccourcis vers un disque non prêt (BitLocker verrouillé, veille) plus considérés comme fantômes ; correction de la redirection WOW64 pour un Python 32 bits.
- Mode Poste Complet : lecteurs réseau exclus, dossiers de mise à niveau Windows (`$WINDOWS.~BT`, `$SysReset`…), `MSOCache` et `AppData` des autres profils protégés ; dossiers propres à PCMopping (audit, quarantaine, `_MEI*`) jamais analysés.
- Dans les dossiers personnels, les éléments jugés « Important — Conserver » par le conseiller local ne sont plus cochés par défaut.

### Performances
- Barre latérale, tableau de bord et maintenance de démarrage (rétention audit / quarantaine) exécutés en arrière-plan : plus de gel à l'ouverture ni à chaque changement de page.
- Explorateur des résultats : insertion des lignes par lots (« Tout afficher » ne fige plus l'interface), index de recherche précalculé, cocher / décocher sans reconstruire le tableau.
- Pages Quarantaine et Historique paginées et chargées en arrière-plan.
- Redimensionnement de la fenêtre et suivi d'analyse allégés (mises à jour regroupées, uniquement si la valeur change) ; liste des lecteurs mise en cache.

### Ajouté (CI & gouvernance)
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
- Durcissement sécurité : quarantaine sur le même volume, journal d'audit JSONL local et gestion stricte des modes de suppression.

---

## [1.0.0] — 2026-11-25

### Ajouté
- Première version publique de PCMopping avec moteur d'analyse 27 catégories, conseiller local hors ligne, analyseur disque, nettoyeur de registre `.reg`, outils système et pipeline GitHub Actions de build/release Windows.

[À venir]: https://github.com/ArthurMages/PCMopping/compare/v1.1.5...HEAD
[1.1.5]: https://github.com/ArthurMages/PCMopping/compare/v1.1.4...v1.1.5
[1.1.4]: https://github.com/ArthurMages/PCMopping/compare/v1.1.3...v1.1.4
[1.1.3]: https://github.com/ArthurMages/PCMopping/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/ArthurMages/PCMopping/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/ArthurMages/PCMopping/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/ArthurMages/PCMopping/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/ArthurMages/PCMopping/releases/tag/v1.0.0
