# Développement

## Environnement

Le dépôt fournit un devcontainer (`.devcontainer/`) qui démarre Kafka, MinIO et ClamAV, puis
installe les dépendances avec [uv](https://docs.astral.sh/uv/) et les hooks pre-commit avec
`prek`. Ouvrez le dépôt dans VS Code et choisissez **Reopen in Container**.

Hors devcontainer, il faut Python 3.14 et uv :

```bash
uv sync --extra dev
```

## Lancer le service

```bash
uv run python -m app                                   # worker
uv run uvicorn app.api:app --port 8000 --reload        # API (autre terminal)
```

Le script `demo/uploadFile.py` envoie des fichiers sains et infectés en parallèle.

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
