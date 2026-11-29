# Développement

## Environnement

Le dépôt fournit un devcontainer (`.devcontainer/`) qui démarre Kafka, MinIO et ClamAV, puis
installe les dépendances avec [uv](https://docs.astral.sh/uv/) et les hooks pre-commit avec
`prek`. Ouvrez le dépôt dans VS Code et choisissez **Reopen in Container**.

Hors devcontainer, il faut Python 3.15 et uv :

```bash
uv sync --extra dev
```

## Lancer le service

```bash
uv run python -m app                                   # worker
uv run uvicorn app.api:app --port 8000 --reload        # API (autre terminal)
```

## Tester une analyse sous le debugger

Le devcontainer définit des identifiants de développement (`CLIENT_ID=dev`,
`CLIENT_SECRET=dev-secret`, `SECRET_KEY`), réservés à un usage local.

1. Dans **Exécuter et déboguer**, lancez **Execute - API + Runtime** : l'API et le worker
   démarrent ensemble sous le debugger.
2. Lancez la tâche **Demo - upload a file to scan** (**Terminal › Exécuter la tâche**) et
   choisissez un fichier sain ou infecté (fichier de test EICAR).

La tâche exécute `demo/upload.py` : elle obtient un jeton, envoie le fichier, puis attend le
verdict. Le script s'utilise aussi en ligne de commande, avec un fichier quelconque :

```bash
uv run python demo/upload.py clean        # ou infected, ou le chemin d'un fichier
```

!!! note
    Après la mise à jour du devcontainer, reconstruisez-le (**Dev Containers: Rebuild
    Container**) pour obtenir les identifiants de développement. Une valeur définie dans `.env`
    remplace celle du devcontainer pour les configurations de debug.

## Vérifications

À lancer avant chaque commit (la CI exécute les mêmes) :

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
```

## Documentation

Cette documentation est construite avec [MkDocs](https://www.mkdocs.org/) et
[Material for MkDocs](https://squidfunk.github.io/mkdocs-material/). Les pages sont dans
`docs/`, la configuration dans `mkdocs.yml`.

```bash
uv run --extra docs mkdocs serve -a 127.0.0.1:8001   # aperçu sur http://127.0.0.1:8001
uv run --extra docs mkdocs build --strict   # construction, comme la CI
```

Le workflow `.github/workflows/docs.yml` construit le site à chaque pull request et le publie
sur GitHub Pages à chaque push sur `main`.

## Branches et versions

- Le développement se fait sur `dev`. `main` ne reçoit que des fusions depuis `dev`.
- Les messages de commit suivent [Conventional Commits](https://www.conventionalcommits.org/)
  (`fix:`, `feat:`, `feat!:`...).
- Les versions sont créées par Release Please : ne modifiez pas la version à la main.
