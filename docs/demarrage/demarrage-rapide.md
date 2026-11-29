# Démarrage rapide

Le fichier `examples/docker/docker-compose.yaml` démarre une pile complète :

- un broker Kafka (mode KRaft) ;
- deux instances ClamAV ;
- MinIO, avec un service `minio-init` qui crée le bucket `scans` et y branche la notification Kafka ;
- le scanner (API et worker), construit depuis le dépôt.

!!! danger "Pour un test local uniquement"
    L'exemple utilise les identifiants root de MinIO (`minioadmin`) et un Kafka sans
    authentification. Ne l'exposez pas tel quel. Voir [Déploiement](deploiement.md).

## 1. Définir les secrets

Le scanner refuse de démarrer sans `CLIENT_ID`, `CLIENT_SECRET` et `SECRET_KEY`. Placez-les dans
l'environnement ou dans un fichier `.env` à côté du fichier Compose :

```bash
export CLIENT_ID=demo
export CLIENT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(64))')"
```

## 2. Démarrer la pile

```bash
docker compose -f examples/docker/docker-compose.yaml up --build -d
```

Le premier démarrage de ClamAV télécharge les signatures : comptez une à deux minutes avant que
le scanner démarre. L'API écoute sur `127.0.0.1:8000`.

## 3. Analyser un fichier

```bash
# Obtenir un jeton
TOKEN=$(curl -s -X POST "http://localhost:8000/api/token" \
  -d "username=$CLIENT_ID" -d "password=$CLIENT_SECRET" | jq -r .access_token)

# Envoyer un fichier
KEY=$(curl -s -X POST "http://localhost:8000/api/v1/upload" \
  -H "Authorization: Bearer $TOKEN" -F "file=@./sample.pdf" | jq -r .key)

# Lire le résultat
curl -s -H "Authorization: Bearer $TOKEN" "http://localhost:8000/api/v1/status/$KEY" | jq
```

Pour tester une détection, utilisez le fichier de test EICAR fourni dans `demo/test_upload.com`.

## 4. Augmenter le nombre de scanners

Les scanners forment un groupe de consommateurs Kafka : ajoutez des instances pour traiter plus
de fichiers en parallèle.

```bash
docker compose -f examples/docker/docker-compose.yaml up --build --scale scanner=3 -d
```

!!! note
    Avec plusieurs instances, la même valeur de `SECRET_KEY` doit être partagée par toutes,
    sinon un jeton émis par une instance est refusé par les autres.

Pour ajouter des instances ClamAV, modifiez `deploy.replicas` du service `clamav` et la liste
`CLAMD_HOSTS` du scanner.
