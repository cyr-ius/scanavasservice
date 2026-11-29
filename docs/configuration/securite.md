# Sécurité

ScanAV as Service reçoit des fichiers non fiables. Cette page résume les protections intégrées
et ce qui reste à votre charge. Pour signaler une vulnérabilité, suivez la
[politique de sécurité](https://github.com/cyr-ius/scanavasservice/security/policy).

## Protections intégrées

### Verdict strict

Seule la réponse exacte `stream: OK` de `clamd` vaut `CLEAN`. Toute réponse inattendue, une
coupure ou un délai dépassé donne `ERROR`, et l'API refuse de télécharger un fichier qui n'est
pas `CLEAN` sans `force=true`.

### Taille des fichiers

`MAX_UPLOAD_SIZE` limite la taille d'un fichier envoyé à `/api/v1/upload` (réponse 413
au-delà). Une requête dont l'en-tête `Content-Length` dépasse la limite est refusée avant
d'être lue. Une requête sans `Content-Length` (envoi `chunked`) est coupée dès que la limite
est dépassée. Limitez aussi la taille des requêtes au niveau du reverse proxy.

### Webhooks (SSRF)

Une URL de webhook est refusée (400 à l'envoi, puis ignorée par le worker) si :

- son schéma n'est pas `http` ou `https` ;
- elle contient des identifiants (`user:pass@`) ;
- son hôte résout vers une adresse privée, loopback, link-local, multicast ou réservée.

La résolution est refaite au moment de l'appel, ce qui empêche le DNS rebinding. Les
redirections ne sont pas suivies et l'appel est limité à `WEBHOOK_TIMEOUT` secondes.

Pour appeler un webhook interne, ajoutez son hôte à `WEBHOOK_ALLOWED_HOSTS` :

```bash
WEBHOOK_ALLOWED_HOSTS=app.intranet.local,hooks.intranet.local
```

!!! warning
    Un hôte listé dans `WEBHOOK_ALLOWED_HOSTS` n'est plus contrôlé. N'y mettez que des hôtes
    de confiance.

### Isolation des fichiers

Un appelant ne voit que les fichiers qu'il a envoyés. Voir
[Authentification](authentification.md#propriete-des-fichiers).

### Image Docker

L'image tourne sous un utilisateur non privilégié et ne contient que `curl`, `netcat` et les
certificats racine en plus de Python.

## À votre charge

- Exposer l'API uniquement derrière un reverse proxy en HTTPS.
- Protéger Kafka (`SASL_SSL`) et MinIO : quiconque peut écrire dans le topic ou poser des tags
  sur les objets peut fausser les résultats.
- Utiliser un compte S3 limité au bucket du service.
- Fournir `SECRET_KEY`, `CLIENT_ID` et `CLIENT_SECRET` par un gestionnaire de secrets.
- Tenir les signatures ClamAV à jour (l'image `clamav/clamav` exécute `freshclam`).
