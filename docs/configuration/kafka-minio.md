# Kafka et MinIO

Le service ne crée ni le bucket, ni le topic, ni la notification : ils relèvent de votre
infrastructure. Cette page décrit ce que le service attend.

## Événements attendus

Le worker consomme `KAFKA_TOPIC` et attend des messages au format des notifications S3 :

```json
{
  "Records": [
    {
      "eventName": "s3:ObjectCreated:Put",
      "s3": {
        "bucket": { "name": "scans" },
        "object": { "key": "1234-uuid", "userMetadata": {} }
      }
    }
  ]
}
```

Seuls les événements `s3:ObjectCreated:Put` déclenchent une analyse.

## MinIO

Déclarez une cible de notification Kafka, par exemple avec les variables d'environnement du
serveur MinIO (cible nommée `SCANS`) :

| Variable                           | Exemple         |
| ---------------------------------- | --------------- |
| `MINIO_NOTIFY_KAFKA_ENABLE_SCANS`  | `on`            |
| `MINIO_NOTIFY_KAFKA_BROKERS_SCANS` | `kafka:9092`    |
| `MINIO_NOTIFY_KAFKA_TOPIC_SCANS`   | `files_to_scan` |

Puis créez le bucket et branchez-y la notification :

```bash
mc alias set local http://minio:9000 <utilisateur> <mot de passe>
mc mb -p local/scans
mc event add local/scans arn:minio:sqs::SCANS:kafka --event put
```

Le service `minio-init` de l'exemple Docker Compose exécute exactement ces commandes.

## Kafka

### Topic et partitions

Les scanners forment un groupe de consommateurs : le nombre de partitions de `KAFKA_TOPIC`
limite le nombre de scanners actifs en même temps. Prévoyez au moins autant de partitions que de
scanners.

### Connexion sécurisée

```bash
KAFKA_SECURITY_PROTOCOL=SASL_SSL
KAFKA_SASL_MECHANISM=SCRAM-SHA-512
KAFKA_SASL_USERNAME=scanner
KAFKA_SASL_PASSWORD=<mot de passe>
KAFKA_SSL_CAFILE=/etc/ssl/kafka-ca.pem   # seulement pour une autorité privée
```

Le certificat et le nom d'hôte du broker sont toujours vérifiés.

### Publication des résultats

Avec `RESULT_TO_KAFKA_TOPIC=true`, chaque résultat est publié en JSON dans `KAFKA_TOPIC_RSLT`
(même format que la réponse de `GET /api/v1/status/{key}`, voir [API](../api.md)).
Utilisez un topic distinct de `KAFKA_TOPIC`.
