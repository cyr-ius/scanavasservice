# Déploiement

## Image Docker

Chaque version est publiée sous forme d'image sur le GitHub Container Registry :

```bash
docker pull ghcr.io/cyr-ius/scanasservice:<version>
```

L'image :

- tourne sous un utilisateur non privilégié (UID `10001`) ;
- expose le port `8000` (API) ;
- déclare un `HEALTHCHECK` sur `GET /api/health`.

## Démarrage du conteneur

Le point d'entrée (`scripts/entrypoint.sh`) :

1. attend que le premier hôte de `CLAMD_HOSTS`, MinIO (`/minio/health/live` sur `S3_ENDPOINT_URL`)
   et le premier broker de `KAFKA_SERVERS` répondent, pendant `STARTUP_WAIT_SECS` secondes
   au plus (120 par défaut) ;
2. lance l'API (`uvicorn app.api:app`) sur `FASTAPI_PORT` (8000 par défaut) et attend qu'elle
   réponde ;
3. lance le worker (`python -m app`).

Le conteneur s'arrête si une dépendance ne répond pas à temps.

## Prérequis d'un déploiement

- **Un bucket S3** dont les événements `s3:ObjectCreated:Put` sont publiés dans le topic
  `KAFKA_TOPIC`. Avec MinIO, voir [Kafka et MinIO](../configuration/kafka-minio.md).
- **Un compte S3 dédié**, limité au bucket du service (lecture, écriture, suppression,
  tags et métadonnées), plutôt que le compte root.
- **Un ou plusieurs démons `clamd`** accessibles en TCP (port 3310 par défaut).
- **Un `SECRET_KEY` fixe**, partagé par toutes les instances.
- **Un reverse proxy** devant l'API, qui termine le TLS et limite la taille des requêtes.

## Checklist de production

- [ ] `SECRET_KEY`, `CLIENT_ID` et `CLIENT_SECRET` sont des valeurs fortes, fournies par un
      gestionnaire de secrets.
- [ ] `S3_ACCESS_KEY` / `S3_SECRET_KEY` correspondent à un compte limité au bucket.
- [ ] Kafka utilise `SASL_SSL` (voir [Kafka et MinIO](../configuration/kafka-minio.md)).
- [ ] L'API n'est exposée que derrière le reverse proxy, en HTTPS.
- [ ] `MAX_UPLOAD_SIZE` et la limite du reverse proxy correspondent à vos fichiers, et restent
      sous la limite de flux de `clamd` (`StreamMaxLength`).
- [ ] `WEBHOOK_ALLOWED_HOSTS` est vide, ou ne liste que des hôtes de confiance.
- [ ] La rétention (`KAFKA_LOG_RETENTION_MS`) convient à votre usage : les fichiers analysés
      sont supprimés au-delà.
