# ScanAV as Service

**ScanAV as Service** (SAVaS) analyse des fichiers avec l'antivirus [ClamAV](https://www.clamav.net/),
en mode service.

- **ClamAV** analyse les fichiers. Plusieurs démons `clamd` peuvent travailler en parallèle :
  le service répartit la charge entre eux.
- **Kafka** transporte les événements de dépôt et, si vous le souhaitez, les résultats.
- **Un stockage S3** (MinIO, par exemple) reçoit les fichiers à analyser, puis les range selon
  le verdict.

## Deux façons de soumettre un fichier

<div class="grid cards" markdown>

- **Par l'API REST**

    Envoyez le fichier à `POST /api/v1/upload`, puis lisez le résultat avec
    `GET /api/v1/status/{key}` ou recevez-le sur un webhook. Voir [API](api.md).

- **Directement dans le bucket**

    Déposez le fichier dans le bucket S3. Le bucket publie un événement dans Kafka, et le worker
    l'analyse. Voir [Architecture](architecture.md).

</div>

Dans les deux cas, le bucket S3 doit publier un événement dans le topic Kafka à chaque dépôt.

## Verdicts

| Statut     | Signification                                                    | Emplacement final         |
| ---------- | ---------------------------------------------------------------- | ------------------------- |
| `PENDING`  | Analyse en attente ou en cours                                   | racine du bucket          |
| `CLEAN`    | `clamd` a répondu exactement `stream: OK`                        | `processed/`              |
| `INFECTED` | `clamd` a trouvé une signature (nom de la signature dans `infos`) | `quarantine/`             |
| `ERROR`    | Toute autre réponse, ou échec de l'analyse                       | `processed/`              |

!!! warning "Un fichier `ERROR` n'est pas sain"
    Un fichier en `ERROR` est rangé dans `processed/`, mais l'API refuse de le télécharger
    sans `force=true`. Traitez-le comme non analysé.

## Pour aller plus loin

- [Démarrage rapide](demarrage/demarrage-rapide.md) : lancer la pile complète avec Docker Compose.
- [Variables d'environnement](configuration/variables.md) : toutes les options du service.
- [Sécurité](configuration/securite.md) : protections intégrées et recommandations.
