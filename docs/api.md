# API

L'API écoute sur le port 8000, sous le préfixe `/api`. Une fois le service démarré :

- Swagger UI : `http://localhost:8000/api/docs`
- Schéma OpenAPI : `http://localhost:8000/api/openapi.json`

Les endpoints `/api/v1/*` exigent un jeton `Bearer` (voir
[Authentification](configuration/authentification.md)).

## Réponse `ScanResponse`

Les endpoints d'envoi et de statut, le webhook et le topic de résultats utilisent le même
format :

```json
{
  "status": "CLEAN",
  "instance": "clamav-1:3310",
  "infos": "none",
  "analyse": 0.12,
  "originalfilename": "sample.pdf",
  "webhook": null,
  "key": "processed/1b4e28ba-2fa1-11d2-883f-0016d3cca427",
  "bucket": "scans",
  "timestamp": "2026-11-29T10:15:02.123456",
  "duration": 0.15
}
```

| Champ              | Description                                                               |
| ------------------ | ------------------------------------------------------------------------- |
| `status`           | `PENDING`, `CLEAN`, `INFECTED` ou `ERROR`                                 |
| `instance`         | Instance `clamd` qui a analysé le fichier                                 |
| `infos`            | Nom de la signature pour `INFECTED`, cause pour `ERROR`                   |
| `analyse`          | Durée (s) de l'analyse par `clamd`                                        |
| `originalfilename` | Nom du fichier envoyé                                                     |
| `webhook`          | URL du webhook enregistrée                                                |
| `key`              | Clé de l'objet dans le bucket (préfixée par `processed/` ou `quarantine/` une fois analysé) |
| `bucket`           | Bucket                                                                    |
| `timestamp`        | Date du résultat                                                          |
| `duration`         | Durée (s) totale du traitement par le worker                              |

## Endpoints

### `POST /api/token`

Échange `CLIENT_ID` / `CLIENT_SECRET` contre un jeton (formulaire `username`, `password`).

```bash
curl -s -X POST "http://localhost:8000/api/token" \
  -d "username=$CLIENT_ID" -d "password=$CLIENT_SECRET"
```

Réponse : `{"access_token": "...", "token_type": "bearer"}`, 401 si les identifiants sont faux,
ou 429 (avec `Retry-After`) après trop d'échecs depuis la même adresse
(voir [Authentification](configuration/authentification.md)).

### `POST /api/v1/upload`

Envoie un fichier (`multipart/form-data`, champ `file`). Le fichier reçoit une clé UUID et
est déposé à la racine de `S3_BUCKET`, ce qui déclenche l'analyse.

| Paramètre (query)   | Description                                                      |
| ------------------- | ---------------------------------------------------------------- |
| `scan-notification` | URL du webhook appelé avec le résultat (128 caractères au plus)  |

```bash
curl -X POST "http://localhost:8000/api/v1/upload?scan-notification=https://example.com/hook" \
  -H "Authorization: Bearer $TOKEN" -F "file=@./sample.pdf"
```

| Code | Cas                                                                   |
| ---- | --------------------------------------------------------------------- |
| 200  | `ScanResponse` avec la clé (`key`) et le statut `PENDING`             |
| 400  | Nom de fichier absent, ou URL de webhook refusée                      |
| 413  | Fichier plus grand que `MAX_UPLOAD_SIZE`                              |
| 503  | Stockage indisponible                                                 |

### `GET /api/v1/status/{key}`

Renvoie le résultat de l'analyse. `key` est la clé renvoyée par l'envoi, sans préfixe : l'API
cherche le fichier à la racine du bucket, puis dans `processed/` et `quarantine/`.

```bash
curl -H "Authorization: Bearer $TOKEN" "http://localhost:8000/api/v1/status/$KEY"
```

| Code | Cas                                                                 |
| ---- | ------------------------------------------------------------------- |
| 200  | `ScanResponse` (`PENDING` tant que l'analyse n'est pas finie)       |
| 404  | Fichier absent, ou appartenant à un autre appelant                   |

### `GET /api/v1/download/{key}`

Télécharge le fichier s'il est `CLEAN`, ou quel que soit son statut avec `force=true`.

```bash
curl -H "Authorization: Bearer $TOKEN" -o sample.pdf \
  "http://localhost:8000/api/v1/download/$KEY"
```

| Code | Cas                                                     |
| ---- | ------------------------------------------------------- |
| 200  | Contenu du fichier (`application/octet-stream`)         |
| 208  | Analyse en cours                                        |
| 402  | Fichier non `CLEAN` et `force` absent                   |
| 404  | Fichier absent, ou appartenant à un autre appelant       |

### `GET /api/v1/monitor/{type}`

- `clamav` : statistiques du `Monitor` (score, charge, échecs par instance) et compteurs du
  scanner (fichiers sains, infectés, erreurs). L'API les demande au worker et attend sa réponse
  5 secondes au plus.
- `bucket` : fichiers de l'appelant présents dans le bucket, avec leur résultat.

### `GET /api/health`

Endpoint de santé, sans authentification. Réponse : 204 No Content.

## Webhook `scan-notification`

Quand un fichier est envoyé avec `scan-notification`, le worker appelle cette URL en `POST`
à la fin de l'analyse, avec un corps `ScanResponse` en JSON (`Content-Type: application/json`).

- L'URL est contrôlée à l'envoi et à l'appel (voir [Sécurité](configuration/securite.md#webhooks-ssrf)).
- L'appel est retenté `RETRY` fois, à `DELAY` secondes d'intervalle, si la réponse n'est pas
  un succès (2xx). Les redirections ne sont pas suivies.
