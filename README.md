# ScanAV as Service (SAVaS)

Permet de réaliser des scans antivirus de fichiers en mode service.
Le moteur ClamAV sert d'antivirus. Kafka sert de bus de messages pour ordonner les scans et récupérer les résultats. MinIO sert de stockage S3 pour déposer/servir les fichiers scannés.

📖 Documentation complète : <https://cyr-ius.github.io/scanavasservice/>

## Contenu du dossier app

L'application a deux composants, lancés ensemble par l'image Docker (`scripts/entrypoint.sh`) :

- le **worker** (`python -m app`) consomme le topic Kafka, envoie les fichiers à ClamAV et écrit le résultat ;
- l'**API REST** (`uvicorn app.api:app`), facultative, permet de déposer un fichier et de lire son résultat.

Il existe deux façons de soumettre un fichier à l'analyse :

- soit en déposant le fichier dans le bucket ;
- soit en l'envoyant par l'API REST.

Dans les deux cas, le bucket S3 doit émettre un événement vers le topic Kafka quand un fichier y est déposé.

### Worker

- `app/__main__.py` : point d'entrée du worker (consommateur Kafka). Il scanne chaque fichier, pose les tags de résultat, déplace le fichier vers `processed/` ou `quarantine/`, appelle le webhook et publie éventuellement le résultat dans Kafka.
- `app/clamav/clamav.py` : `ClamAVScanner`, communication avec les démons clamd par le protocole INSTREAM. Seule la réponse exacte `stream: OK` vaut CLEAN ; toute autre réponse inattendue donne ERROR.
- `app/clamav/monitor.py` : `Monitor`, statistiques par instance ClamAV et choix de l'instance la plus efficace (voir [Équilibrage de charge](#équilibrage-de-charge)).
- `app/storage/s3.py` : `S3Storage`, accès au stockage S3 (lecture, métadonnées, tags, déplacement, parcours du bucket).
- `app/webhook.py` : appel des webhooks, protégé contre les requêtes vers des adresses internes (SSRF).
- `app/helpers.py`, `app/utils.py`, `app/logging.py`, `app/const.py` : utilitaires, paramètres Kafka, journaux et variables d'environnement.

### API

- `app/api/__init__.py` : endpoints d'upload, de statut, de téléchargement et de supervision.
- `app/api/depends.py` : authentification par jeton OIDC d'un IdP tiers, ou par jeton obtenu avec `CLIENT_ID`/`CLIENT_SECRET`. Chaque fichier envoyé par l'API est rattaché à l'appelant, qui est seul à pouvoir le lire.

## Variables d'environnement importantes

La section suivante documente toutes les variables et options que vous pouvez passer ou ajuster via docker-compose (ou via l'environnement) pour contrôler le comportement des services. Les valeurs indiquées sont des exemples, ou les valeurs de `examples/docker/docker-compose.yaml`.

Remarque : certaines valeurs sont spécifiques à l'image Kafka et à sa configuration — adaptez-les selon votre environnement.

### Service scanner (conteneur scanner)

- KAFKA_SERVERS
  - Description : adresse bootstrap du broker Kafka.
  - Exemple : kafka:9092
- KAFKA_TOPIC
  - Description : topic Kafka d'entrée (messages de fichiers à scanner).
  - Exemple : files_to_scan
- KAFKA_TOPIC_RSLT
  - Description : topic Kafka de sortie (résultats de scan), utilisé seulement si RESULT_TO_KAFKA_TOPIC vaut true. Par défaut : la valeur de KAFKA_TOPIC.
  - Exemple : scan_results
- RESULT_TO_KAFKA_TOPIC
  - Description : publie les résultats de scan dans KAFKA_TOPIC_RSLT.
  - Exemple : false (par défaut)
- S3_ENDPOINT_URL
  - Description : endpoint MinIO / S3 pour stockage des fichiers.
  - Exemple : http://minio:9000
- S3_ACCESS_KEY / S3_SECRET_KEY
  - Description : identifiants pour accéder à MinIO. Aucune valeur par défaut : si elles sont absentes, la chaîne d'identifiants de botocore est utilisée (variables AWS_*, profil, rôle d'instance). Utilisez un compte de service limité au bucket plutôt que le compte root de MinIO.
  - Exemple : scanner / <mot de passe fort>
- S3_BUCKET
  - Description : bucket utilisé pour déposer les fichiers à scanner.
  - Exemple : scans
- S3_SCAN_RESULT
  - Description : préfixe/dossier où placer les fichiers scannés (résultats CLEAN).
  - Exemple : processed
- S3_SCAN_QUARANTINE
  - Description : préfixe/dossier où placer les fichiers détectés comme infectés.
  - Exemple : quarantine

#### Variables de sécurité (API, webhooks, Kafka)

- SECRET_KEY
  - Description : clé de signature HS256 des jetons délivrés par `/token`. Si elle est absente, une clé aléatoire est générée au démarrage : les jetons ne survivent pas à un redémarrage et ne sont pas partagés entre instances. **Obligatoire** avec plusieurs instances.
  - Exemple : sortie de `python -c "import secrets; print(secrets.token_urlsafe(64))"`
- MAX_UPLOAD_SIZE
  - Description : taille maximale (octets) d'un fichier envoyé à `/v1/upload` (réponse 413 au-delà). Limitez aussi la taille des requêtes au niveau du reverse proxy.
  - Exemple : 104857600 (100 Mio, valeur par défaut)
- WEBHOOK_ALLOWED_HOSTS
  - Description : hôtes de webhook autorisés même s'ils résolvent vers une adresse privée (séparés par des virgules). Par défaut, les webhooks vers des adresses privées, loopback, link-local ou réservées sont refusés (protection SSRF) et les redirections ne sont pas suivies.
  - Exemple : app.intranet.local,hooks.intranet.local
- WEBHOOK_TIMEOUT
  - Description : délai maximal (secondes) d'un appel de webhook.
  - Exemple : 10
- KAFKA_SECURITY_PROTOCOL
  - Description : protocole Kafka (PLAINTEXT, SSL, SASL_PLAINTEXT, SASL_SSL), appliqué tel quel. Avec SSL/SASL_SSL, le certificat et le nom d'hôte du broker sont toujours vérifiés (TLS 1.2 minimum). Les anciennes variables SSL_VERIFY_MODE et SSL_CHECK_HOSTNAME ne sont plus prises en compte.
  - Exemple : SASL_SSL
- KAFKA_SASL_MECHANISM / KAFKA_SASL_USERNAME / KAFKA_SASL_PASSWORD
  - Description : authentification SASL (protocoles SASL_*).
- KAFKA_SSL_CAFILE
  - Description : fichier PEM d'une autorité de certification privée à approuver pour le broker (certificats auto-signés).
  - Exemple : /etc/ssl/kafka-ca.pem

Chaque fichier déposé par l'API est rattaché à l'identité de l'appelant : `/v1/status`, `/v1/download` et `/v1/monitor/bucket` ne donnent accès qu'à ses propres fichiers.

#### Variables ClamAV

- CLAMD_HOSTS
  - Description : liste de daemons ClamAV (host:port) séparés par des virgules.
  - Exemple : "scanasservice-clamav-1:3310,scanasservice-clamav-2:3310"
- CLAMD_CNX_TIMEOUT
  - Description : timeout (secondes) pour établir la connexion TCP vers clamd et attendre la réponse INSTREAM.
  - Exemple : 10
- RETRY
  - Description : nombre de tentatives (sur différents hosts) avant d'abandonner le scan.
  - Exemple : 3
- DELAY
  - Description : délai de base (secondes) utilisé pour backoff exponentiel entre tentatives.
  - Exemple : 0.5

#### Variables Worker

- MAX_CONCURRENT_SCANS (ou WORKER_POOL)
  - Description : nombre maximum de scans concurrents dans le scanner.
  - Exemple : 4 (ou 8 selon docker-compose)

#### Variables Logging

- LOG_LEVEL
  - Description: préciser le niveau de log du scanner.
  - Exemple: INFO (ou WARNING, ERROR, DEBUG)
- LIB_LOG_LEVEL
  - Description: préciser le niveau de log pour les librairies tierces.
  - Exemple: INFO (ou WARNING, ERROR, DEBUG)

#### Variables d'équilibrage adaptatif

- BUSY_WEIGHT
  - Description : poids du nombre de tâches en cours dans l'algorithme d'équilibrage adaptatif.
  - Exemple : 1.0
- FAILURE_WEIGHT
  - Description : poids appliqué au nombre d'échecs pour pénaliser un hôte.
  - Exemple : 5.0
- COOLDOWN_THRESHOLD
  - Description : nombre d'échecs consécutifs avant qu'un host entre en cooldown.
  - Exemple : 3
- COOLDOWN_SECONDS
  - Description : durée (secondes) du cooldown appliqué à un host après COOLDOWN_THRESHOLD échecs.
  - Exemple : 60
- EMA_ALPHA
  - Description : alpha pour l'exponential moving average (moyenne mobile) du temps de scan.
  - Exemple : 0.2

Conseil : ajustez ces variables selon votre charge et votre topologie. Par exemple augmentez MAX_CONCURRENT_SCANS pour plus de parallélisme, ou réduisez RETRY si vos daemons sont instables.

### Service Kafka (variables Kafka importantes)

Ces variables sont définies pour l'image kafka et contrôlent le broker. Modifiez-les si vous avez des besoins réseau/production.

- KAFKA_BROKER_ID
  - Description : identifiant du broker.
  - Exemple : 1
- KAFKA_PROCESS_ROLES
  - Description : rôles du processus (broker,controller...).
  - Exemple : broker,controller
- KAFKA_CONTROLLER_QUORUM_VOTERS
  - Description : configuration du quorum controller (pour Kafka KRaft).
  - Exemple : 1@localhost:9093
- KAFKA_CONTROLLER_LISTENER_NAMES
  - Exemple : CONTROLLER
- KAFKA_LISTENERS
  - Description : sockets d'écoute et ports exposés par Kafka dans le conteneur.
  - Exemple : PLAINTEXT://:9092,CONTROLLER://:9093
- KAFKA_LISTENER_SECURITY_PROTOCOL_MAP
  - Exemple : PLAINTEXT:PLAINTEXT,CONTROLLER:PLAINTEXT
- KAFKA_ADVERTISED_LISTENERS
  - Description : valeurs annoncées aux clients externes. Adaptez à votre réseau.
  - Exemple : PLAINTEXT://kafka:9092
- KAFKA_INTER_BROKER_LISTENER_NAME
  - Exemple : PLAINTEXT
- KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR
  - Exemple : 1
- KAFKA_NUM_PARTITIONS
  - Description : nombre de partitions par topic créé automatiquement.
  - Exemple : 4
- KAFKA_AUTO_CREATE_TOPICS_ENABLE
  - Exemple : "true"
- KAFKA_LOG_RETENTION_MS
  - Exemple : 86400000

Notes Kafka :

- En environnement de production, ajustez replication factor, partitions, et listeners selon votre cluster.
- Les healthchecks définis dans docker-compose permettent d'attendre que Kafka soit prêt.

### Service MinIO (variables MinIO)

- MINIO_ROOT_USER / MINIO_ROOT_PASSWORD
  - Description : identifiants administrateur MinIO.
  - Exemple : minioadmin / minioadmin
- MINIO_NOTIFY_KAFKA_ENABLE_SCANS
  - Description : activer les notifications Kafka lors de dépôt de fichiers.
  - Exemple : "on"
- MINIO_NOTIFY_KAFKA_BROKERS_SCANS
  - Description : broker Kafka pour les notifications MinIO.
  - Exemple : kafka:9092
- MINIO_NOTIFY_KAFKA_TOPIC_SCANS
  - Description : topic Kafka où MinIO publie les événements de dépôt.
  - Exemple : "files_to_scan"

MinIO options :

- `command: server /data` et `volumes` contrôlent le stockage persistant.
- Le service `minio-init` utilise `mc` pour créer le bucket `scans` ; vous pouvez adapter le nom du bucket ou les scripts d'initialisation.

### Service ClamAV

- Image : clamav/clamav:1.5.1
- Protocol INSTREAM : le scanner utilise le protocole INSTREAM pour envoyer les fichiers en streaming vers clamd
  - Commande : `nINSTREAM\0` (null-byte terminé, pas newline)
  - Format : [chunk_size:4bytes][chunk_data] répété, terminé par [0x00000000]
- Debugging ClamAV :
  - Variables d'environnement : CLAMD_LOG_LEVEL=debug, CLAMD_LOG_FILE=/var/log/clamav/clamd.log
  - Consulter les logs : `docker compose logs -f clamav`
- Dans docker-compose l'exemple crée 2 réplicas :
  - deploy.replicas: 2
  - Vous pouvez augmenter ou diminuer le nombre d'instances ClamAV (ou utiliser `docker compose up --scale clamav=N`).

## Lancer avec Docker Compose

Un exemple complet (Kafka, MinIO, deux instances ClamAV et le scanner) est fourni dans `examples/docker/docker-compose.yaml`. Définissez d'abord `CLIENT_ID`, `CLIENT_SECRET` et `SECRET_KEY` (dans l'environnement ou un fichier `.env`), puis :

```bash
docker compose -f examples/docker/docker-compose.yaml up --build -d
```

Pour exécuter plusieurs instances du scanner (parallélisation via le groupe de consommateurs Kafka) :

```bash
docker compose -f examples/docker/docker-compose.yaml up --build --scale scanner=3 -d
```

L'API n'écoute que sur `127.0.0.1:8000`. Les identifiants MinIO de l'exemple (`minioadmin`) ne conviennent qu'à un test local.

## Développement

Le dépôt fournit un devcontainer (`.devcontainer/`) qui démarre Kafka, MinIO et ClamAV, puis installe les dépendances avec `uv` et les hooks pre-commit avec `prek`. Ouvrez le dépôt dans VS Code et choisissez « Reopen in Container ».

Lancer le worker et l'API dans le devcontainer :

```bash
uv run python -m app                                   # worker
uv run uvicorn app.api:app --port 8000 --reload        # API (autre terminal)
```

Vérifications avant un commit :

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
```

## Utilisation de l'API

L'API écoute sur le port 8000, sous le préfixe `/api`. La documentation interactive et le schéma OpenAPI sont accessibles après démarrage :

- Swagger UI : http://localhost:8000/api/docs
- OpenAPI JSON : http://localhost:8000/api/openapi.json

### Authentification

Les endpoints `/api/v1/*` exigent un jeton `Bearer` :

- soit un jeton OIDC émis par l'IdP configuré (`OIDC_ISSUER`, `OIDC_JWKS_URL`) ;
- soit un jeton obtenu avec `CLIENT_ID`/`CLIENT_SECRET` (aucune connexion possible si ces variables ne sont pas définies) :

```bash
TOKEN=$(curl -s -X POST "http://localhost:8000/api/token" \
  -d "username=$CLIENT_ID" -d "password=$CLIENT_SECRET" | jq -r .access_token)
```

Un fichier envoyé par l'API n'est visible que de l'appelant qui l'a envoyé. Pour un autre appelant, il est introuvable (404). Les fichiers sans propriétaire (déposés directement dans le bucket, ou avant cette version) restent lisibles par tout appelant authentifié qui connaît leur clé.

### Endpoints

- `POST /api/v1/upload`
  - Téléverse un fichier (`multipart/form-data`, champ `file`) dans le bucket `S3_BUCKET`. MinIO publie alors l'événement qui déclenche le scan.
  - Paramètre optionnel `scan-notification` : URL du webhook appelé avec le résultat (128 caractères au plus). Une URL qui vise une adresse non publique est refusée (400), sauf pour les hôtes listés dans `WEBHOOK_ALLOWED_HOSTS`.
  - Taille limitée par `MAX_UPLOAD_SIZE` (413 au-delà).
  - Réponse : `ScanResponse` avec la clé (`key`) du fichier et le statut `PENDING`.
    ```bash
    curl -X POST "http://localhost:8000/api/v1/upload" \
      -H "Authorization: Bearer $TOKEN" -F "file=@./sample.pdf"
    ```

- `GET /api/v1/status/{key}`
  - Renvoie le résultat du scan, lu dans les tags du fichier. Tant que le scan n'est pas fini, le statut vaut `PENDING`.
  - Réponse : `ScanResponse`, par exemple :
    ```json
    {
      "bucket": "scans",
      "key": "processed/1234-uuid",
      "status": "CLEAN",
      "infos": null,
      "original_filename": "sample.pdf",
      "instance": "clamav1:3310",
      "analyse": 0.123
    }
    ```
    ```bash
    curl -H "Authorization: Bearer $TOKEN" "http://localhost:8000/api/v1/status/1234-uuid"
    ```

- `GET /api/v1/download/{key}`
  - Télécharge le fichier si son statut est `CLEAN`, ou quel que soit son statut avec `force=true`. Réponse 208 si le scan est en cours, 402 si le fichier n'est pas sain et que `force` n'est pas demandé.
    ```bash
    curl -H "Authorization: Bearer $TOKEN" -o sample.pdf \
      "http://localhost:8000/api/v1/download/1234-uuid"
    ```

- `GET /api/v1/monitor/{type}`
  - `clamav` : dernières statistiques des instances ClamAV ; `bucket` : fichiers de l'appelant présents dans le bucket.

- `GET /api/health`
  - Endpoint de santé, sans authentification. Réponse : 204 No Content. Il remplace `/api/heartbeat`.

## Architecture et flux de traitement

### Flux upload via API

1. Le client envoie un fichier via `POST /api/v1/upload`
2. Le fichier est stocké dans S3 (bucket `scans`)
3. MinIO publie l'événement de dépôt sur KAFKA_TOPIC
4. Le worker (`python -m app`) consomme le message Kafka
5. Le worker récupère le fichier depuis S3 et le scanne via ClamAV
6. Le résultat est inscrit dans des Tags sur le fichier
7. Le client interroge `GET /api/v1/status/{key}` pour récupérer le résultat
8. Si CLEAN, le fichier est déplacé vers `processed/`. Si INFECTED, vers `quarantine/`.

### Flux via MinIO event notification

1. Client dépose un fichier directement dans le bucket MinIO
2. MinIO émet un événement vers Kafka (configuré via MINIO*NOTIFY_KAFKA*\*)
3. Les étapes 4-8 sont identiques au flux API

### Équilibrage de charge

`app/clamav/monitor.py` implémente un **algorithme d'équilibrage adaptatif** entre les instances listées dans `CLAMD_HOSTS`. Pour chaque fichier, il choisit l'instance qui a le score le plus bas :

```text
score = busy × BUSY_WEIGHT + avg_time + failures × FAILURE_WEIGHT (+ pénalité en cooldown)
```

- `busy` : nombre de scans en cours sur l'instance ;
- `avg_time` : durée moyenne d'un scan, en moyenne mobile exponentielle (`EMA_ALPHA`) ;
- `failures` : échecs consécutifs. Au-delà de `COOLDOWN_THRESHOLD`, l'instance est écartée pendant `COOLDOWN_SECONDS`, et ses compteurs d'échecs sont remis à zéro périodiquement.

Si aucune instance n'est disponible, le worker revient à un tourniquet (round-robin).
