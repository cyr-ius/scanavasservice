# Architecture

## Composants

L'application a deux composants, lancés ensemble par l'image Docker :

- le **worker** (`python -m app`) consomme le topic Kafka, envoie les fichiers à ClamAV,
  écrit le résultat et range les fichiers ;
- l'**API REST** (`uvicorn app.api:app`), facultative, permet de déposer un fichier et de lire
  son résultat.

| Module                  | Rôle                                                                    |
| ----------------------- | ----------------------------------------------------------------------- |
| `app/__main__.py`       | Worker : consommateur Kafka, analyse, rangement, webhook, publication    |
| `app/clamav/clamav.py`  | `ClamAVScanner` : dialogue avec `clamd` par le protocole INSTREAM       |
| `app/clamav/monitor.py` | `Monitor` : statistiques par instance et choix de la meilleure instance |
| `app/storage/s3.py`     | `S3Storage` : lecture, métadonnées, tags, déplacement, nettoyage        |
| `app/webhook.py`        | Appel des webhooks, protégé contre les requêtes internes (SSRF)         |
| `app/api/__init__.py`   | Endpoints de l'API                                                      |
| `app/api/depends.py`    | Authentification (OIDC ou jeton local) et identité du propriétaire      |
| `app/const.py`          | Lecture des variables d'environnement                                   |

## Flux de traitement

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant A as API
    participant S as Bucket S3
    participant K as Kafka
    participant W as Worker
    participant AV as clamd

    C->>A: POST /api/v1/upload
    A->>S: dépôt du fichier (clé UUID)
    A-->>C: key, status PENDING
    S->>K: événement s3:ObjectCreated:Put
    K->>W: message
    W->>S: tag status=PENDING
    W->>AV: INSTREAM (contenu du fichier)
    AV-->>W: stream: OK / FOUND
    W->>S: déplacement vers processed/ ou quarantine/ + tags du résultat
    W-)C: webhook (si demandé)
    W-)K: résultat (si RESULT_TO_KAFKA_TOPIC)
    C->>A: GET /api/v1/status/{key}
    A->>S: lecture des tags
    A-->>C: résultat
```

Un fichier déposé directement dans le bucket suit le même chemin à partir de l'étape 4.

### Détails

- Le worker ne traite que les événements `s3:ObjectCreated:Put`. Les objets techniques du
  service (statistiques, marqués par la métadonnée `Lock-Id`) sont ignorés.
- Le résultat est écrit dans les **tags S3** de l'objet (`status`, `timestamp`, `duration`,
  `instance`, `infos`, `analyse`). L'API lit ces tags pour répondre.
- Les fichiers `CLEAN` et `ERROR` vont dans `S3_SCAN_RESULT` (`processed/`), les fichiers
  `INFECTED` dans `S3_SCAN_QUARANTINE` (`quarantine/`).
- `MAX_CONCURRENT_SCANS` limite le nombre d'analyses simultanées par worker.
- En cas d'erreur S3 (clé, verrou, déplacement), l'analyse est retentée `RETRY` fois, à
  `DELAY` secondes d'intervalle. Les appels de webhook suivent la même règle.

### Nettoyage

Une tâche de fond supprime de `processed/` et `quarantine/` les fichiers plus anciens que
`KAFKA_LOG_RETENTION_MS` (24 h par défaut). Elle s'exécute toutes les
`KAFKA_LOG_RETENTION_MS / 2`.

## Protocole INSTREAM

Le scanner envoie le fichier à `clamd` en flux, sans l'écrire sur disque :

1. commande `nINSTREAM\n` ;
2. blocs `[taille sur 4 octets, big-endian][données]`, de `CLAMD_CHUNK_SIZE` octets ;
3. bloc final de taille `0`.

Seule la réponse exacte `stream: OK` donne `CLEAN`. `stream: <signature> FOUND` donne
`INFECTED`. Toute autre réponse donne `ERROR`. Un fichier qui dépasse la limite de flux de
`clamd` (`StreamMaxLength`) provoque une erreur.

## Équilibrage de charge

`Monitor` choisit, pour chaque fichier, l'instance de `CLAMD_HOSTS` qui a le score le plus bas :

```text
score = busy × BUSY_WEIGHT + avg_time + failures × FAILURE_WEIGHT (+ pénalité en cooldown)
```

- `busy` : nombre d'analyses en cours sur l'instance ;
- `avg_time` : durée moyenne d'une analyse, en moyenne mobile exponentielle (`EMA_ALPHA`) ;
- `failures` : échecs consécutifs. Au-delà de `COOLDOWN_THRESHOLD`, l'instance est écartée
  pendant `COOLDOWN_SECONDS`, puis ses échecs sont remis à zéro.

Si toutes les instances sont en cooldown, le worker revient à un tourniquet (round-robin).

Les statistiques sont consultables avec `GET /api/v1/monitor/clamav` (voir [API](api.md)).
