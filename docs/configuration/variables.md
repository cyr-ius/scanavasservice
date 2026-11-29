# Variables d'environnement

Toute la configuration passe par des variables d'environnement, lues au démarrage
(`app/const.py`). Les valeurs par défaut sont celles du code.

## Kafka

| Variable                 | Défaut              | Description                                                                  |
| ------------------------ | ------------------- | ---------------------------------------------------------------------------- |
| `KAFKA_SERVERS`          | `kafka:9092`        | Brokers Kafka, séparés par des virgules                                      |
| `KAFKA_TOPIC`            | `files_to_scan`     | Topic des événements de dépôt                                                |
| `RESULT_TO_KAFKA_TOPIC`  | `false`             | `true` publie chaque résultat dans `KAFKA_TOPIC_RSLT`                        |
| `KAFKA_TOPIC_RSLT`       | valeur de `KAFKA_TOPIC` | Topic des résultats                                                      |
| `KAFKA_LOG_RETENTION_MS` | `86400000` (24 h)   | Âge au-delà duquel les fichiers analysés sont supprimés                      |
| `KAFKA_SECURITY_PROTOCOL`| `PLAINTEXT`         | `PLAINTEXT`, `SSL`, `SASL_PLAINTEXT` ou `SASL_SSL`                           |
| `KAFKA_SASL_MECHANISM`   | `PLAIN`             | Mécanisme SASL (protocoles `SASL_*`)                                         |
| `KAFKA_SASL_USERNAME`    | —                   | Utilisateur SASL                                                             |
| `KAFKA_SASL_PASSWORD`    | —                   | Mot de passe SASL                                                            |
| `KAFKA_SSL_CAFILE`       | —                   | Fichier PEM d'une autorité de certification privée à approuver               |

Avec `SSL` ou `SASL_SSL`, le certificat et le nom d'hôte du broker sont toujours vérifiés
(TLS 1.2 minimum). Les anciennes variables `SSL_VERIFY_MODE` et `SSL_CHECK_HOSTNAME` sont
ignorées : un avertissement est écrit si elles valent `false`.

## Stockage S3

| Variable             | Défaut              | Description                                                         |
| -------------------- | ------------------- | ------------------------------------------------------------------- |
| `S3_ENDPOINT_URL`    | `http://minio:9000` | Endpoint S3                                                         |
| `S3_ACCESS_KEY`      | —                   | Clé d'accès                                                         |
| `S3_SECRET_KEY`      | —                   | Clé secrète                                                         |
| `S3_BUCKET`          | `scans`             | Bucket des fichiers à analyser                                      |
| `S3_SCAN_RESULT`     | `processed`         | Préfixe des fichiers `CLEAN` et `ERROR`                             |
| `S3_SCAN_QUARANTINE` | `quarantine`        | Préfixe des fichiers `INFECTED`                                     |

Sans `S3_ACCESS_KEY` / `S3_SECRET_KEY`, botocore utilise sa chaîne d'identifiants habituelle
(variables `AWS_*`, profil, rôle d'instance).

## ClamAV

| Variable            | Défaut        | Description                                                              |
| ------------------- | ------------- | ------------------------------------------------------------------------ |
| `CLAMD_HOSTS`       | `clamav:3310` | Démons `clamd` (`hôte:port`), séparés par des virgules. Port par défaut : 3310 |
| `CLAMD_CNX_TIMEOUT` | `120`         | Délai (s) de connexion à `clamd` et d'attente de sa réponse              |
| `CLAMD_CHUNK_SIZE`  | `4096`        | Taille (octets) des blocs envoyés par INSTREAM                           |

## Worker

| Variable               | Défaut | Description                                                         |
| ---------------------- | ------ | ------------------------------------------------------------------- |
| `MAX_CONCURRENT_SCANS` | `10`   | Analyses simultanées par worker                                     |
| `RETRY`                | `3`    | Tentatives en cas d'erreur S3 ou d'échec d'un webhook               |
| `DELAY`                | `20`   | Délai (s) entre deux tentatives                                     |

## Équilibrage de charge

Voir [Architecture](../architecture.md#equilibrage-de-charge).

| Variable             | Défaut | Description                                                     |
| -------------------- | ------ | --------------------------------------------------------------- |
| `BUSY_WEIGHT`        | `1.0`  | Poids des analyses en cours dans le score                       |
| `FAILURE_WEIGHT`     | `5.0`  | Poids des échecs consécutifs dans le score                      |
| `COOLDOWN_THRESHOLD` | `3`    | Échecs consécutifs avant la mise à l'écart d'une instance       |
| `COOLDOWN_SECONDS`   | `60`   | Durée (s) de la mise à l'écart                                  |
| `EMA_ALPHA`          | `0.2`  | Coefficient de la moyenne mobile exponentielle des durées       |

## API et authentification

Voir [Authentification](authentification.md).

| Variable                      | Défaut                      | Description                                                       |
| ----------------------------- | --------------------------- | ----------------------------------------------------------------- |
| `CLIENT_ID`                   | —                           | Identifiant client (jeton local et introspection OIDC)            |
| `CLIENT_SECRET`               | —                           | Secret client                                                     |
| `SECRET_KEY`                  | aléatoire au démarrage      | Clé de signature HS256 des jetons délivrés par `/api/token`       |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `30`                        | Durée de validité des jetons locaux                               |
| `LOGIN_MAX_FAILURES`          | `5`                         | Échecs de `/api/token` tolérés par adresse (`0` : sans limite)    |
| `LOGIN_WINDOW_SECONDS`        | `300`                       | Fenêtre (s) de comptage des échecs, et durée du blocage           |
| `OIDC_ISSUER`                 | —                           | URL de l'émetteur OIDC. Active l'authentification OIDC            |
| `OIDC_JWKS_URL`               | —                           | URL des clés JWKS de l'émetteur                                   |
| `CLIENT_SCOPES`               | `openid,profile,email,groups` | Scopes OIDC                                                     |
| `MAX_UPLOAD_SIZE`             | `104857600` (100 Mio)       | Taille maximale d'un fichier envoyé à `/api/v1/upload`            |
| `WEBHOOK_ALLOWED_HOSTS`       | —                           | Hôtes de webhook autorisés malgré une adresse privée              |
| `WEBHOOK_TIMEOUT`             | `10`                        | Délai maximal (s) d'un appel de webhook                           |
| `VERSION`                     | `0.0.0`                     | Version affichée par l'API (fixée par l'image)                    |

## Journaux

| Variable        | Défaut    | Description                                     |
| --------------- | --------- | ----------------------------------------------- |
| `LOG_LEVEL`     | `INFO`    | Niveau des journaux de l'application            |
| `LIB_LOG_LEVEL` | `WARNING` | Niveau des journaux des bibliothèques tierces   |

## Conteneur

Lues par `scripts/entrypoint.sh` uniquement.

| Variable            | Défaut | Description                                              |
| ------------------- | ------ | -------------------------------------------------------- |
| `FASTAPI_PORT`      | `8000` | Port d'écoute de l'API                                   |
| `STARTUP_WAIT_SECS` | `120`  | Attente maximale (s) des dépendances au démarrage        |
