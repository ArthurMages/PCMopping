# Politique de sécurité

## Versions prises en charge

Seule la branche mineure courante reçoit les correctifs de sécurité et de stabilité :

| Version | Prise en charge |
| :--- | :---: |
| `1.1.x` | Oui |
| `< 1.1.0` | Non |

---

## Signaler une vulnérabilité

**Merci de ne pas ouvrir d'issue GitHub publique pour une faille de sécurité.**

Utilisez de préférence le canal privé GitHub Security Advisories :
- Ouvrir un signalement confidentiel : https://github.com/ArthurMages/PCMopping/security/advisories/new

Indiquez si possible :
- La version exacte de PCMopping (`1.1.x`) et le mode d'exécution (`PCMopping-Setup-*.exe` ou sources Python)
- Les étapes précises de reproduction ou l'entrée concernée (chemin, registre, archive, CLI)
- L'impact estimé et, le cas échéant, une piste de correctif

---

## Modèle de sécurité de PCMopping

- **Aucune télémétrie** : toutes les analyses, le conseiller local et la journalisation s'exécutent localement hors ligne.
- **Quarantaine & Registre** : déplacement sur le même volume sans écrasement silencieux lors de la restauration, et sauvegarde `.reg` UTF-16LE avant modification du Registre Windows.
- **Défenses fichiers & installateur** :
  - Vérification des chemins lors de l'extraction de l'archive (`installer_ops.py`) contre les traversées de répertoire (Zip-Slip).
  - Refus des jonctions/reparse points NTFS et suivi de liens symboliques lors du broyage et du nettoyage.
  - Ignorance des placeholders cloud OneDrive afin d'éviter leur téléchargement involontaire.
  - Neutralisation des formules lors des exports CSV (`sanitize_csv_cell`).

---

## Vérification d'intégrité & Windows SmartScreen

- Les binaires officiels sont compilés automatiquement par GitHub Actions (`.github/workflows/release.yml`) sur des runners Windows propres.
- À compter des prochaines publications CI (à partir de la 1.1.5), un fichier `SHA256SUMS.txt` accompagne l'installateur dans les assets de chaque release afin de contrôler localement l'empreinte via PowerShell :

```powershell
Get-FileHash .\PCMopping-Setup-<version>.exe -Algorithm SHA256
```

- L'exécutable n'étant pas signé numériquement par un certificat éditeur payant, Microsoft Defender SmartScreen peut afficher un avertissement lors de la première exécution. Vous pouvez vérifier l'origine du binaire en contrôlant l'historique du workflow de release ou en compilant vous-même l'exécutable via `build.bat`.
