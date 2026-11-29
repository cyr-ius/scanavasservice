# Authentification

Les endpoints `/api/v1/*` exigent un jeton `Bearer`. Deux sources de jetons sont acceptées,
essayées l'une après l'autre.

## Jeton local (`CLIENT_ID` / `CLIENT_SECRET`)

`POST /api/token` échange `CLIENT_ID` et `CLIENT_SECRET` contre un jeton JWT signé avec
`SECRET_KEY` (HS256), valable `ACCESS_TOKEN_EXPIRE_MINUTES` minutes.

```bash
TOKEN=$(curl -s -X POST "http://localhost:8000/api/token" \
  -d "username=$CLIENT_ID" -d "password=$CLIENT_SECRET" | jq -r .access_token)
```

- Si `CLIENT_ID` ou `CLIENT_SECRET` est vide, aucune connexion n'est possible.
- Les identifiants sont comparés en temps constant.
- Après `LOGIN_MAX_FAILURES` échecs (5 par défaut) depuis une même adresse en
  `LOGIN_WINDOW_SECONDS` secondes (300 par défaut), `/api/token` répond 429 avec un en-tête
  `Retry-After`, même si les identifiants sont bons. Le compteur est en mémoire : il repart
  de zéro au redémarrage. Derrière un reverse proxy, toutes les requêtes viennent de son
  adresse : limitez aussi les tentatives au niveau du proxy.
- Si `SECRET_KEY` est absente, une clé aléatoire est générée au démarrage : les jetons ne
  survivent pas à un redémarrage et ne sont pas partagés entre instances.

!!! tip "Générer une clé"
    ```bash
    python -c "import secrets; print(secrets.token_urlsafe(64))"
    ```

## Jeton OIDC

Si `OIDC_ISSUER` est défini, l'API accepte aussi les jetons émis par ce fournisseur d'identité.
Pour chaque jeton, elle :

1. appelle l'endpoint `{OIDC_ISSUER}/introspection` avec `CLIENT_ID` / `CLIENT_SECRET` ;
2. refuse le jeton s'il n'est pas actif ou si son `client_id` n'est pas `CLIENT_ID` ;
3. lit l'identité de l'appelant sur `{OIDC_ISSUER}/userinfo`.

Le fournisseur doit donc exposer les endpoints `/introspection` et `/userinfo` sous
`OIDC_ISSUER`, et le client `CLIENT_ID` doit être autorisé à introspecter les jetons.

## Propriété des fichiers

Chaque fichier envoyé par l'API est rattaché à l'appelant : un identifiant opaque (empreinte
SHA-256 du sujet OIDC ou de `CLIENT_ID`) est stocké dans la métadonnée `Owner` de l'objet S3.

- `/v1/status`, `/v1/download` et `/v1/monitor/bucket` ne donnent accès qu'aux fichiers de
  l'appelant. Pour un autre appelant, le fichier est introuvable (404).
- Les fichiers sans propriétaire (déposés directement dans le bucket, ou avant l'ajout de cette
  protection) restent lisibles par tout appelant authentifié qui connaît leur clé.

!!! note
    Tous les clients qui utilisent le même `CLIENT_ID` partagent la même identité, donc les
    mêmes fichiers.
