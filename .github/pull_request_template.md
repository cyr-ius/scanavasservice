## Description

<!-- Quoi et pourquoi. Lien vers l'issue le cas échéant (« Closes #123 »). -->

## Type de changement

<!-- Cochez ce qui s'applique. Il détermine la prochaine version (voir AGENTS.md). -->

- [ ] Correction (`fix:`, version `Z`)
- [ ] Fonctionnalité (`feat:`, version `Y`)
- [ ] Rupture de compatibilité (version `X`) : endpoint, paramètre d'API ou variable
      d'environnement retiré ou renommé
- [ ] Documentation, tests, CI ou outillage uniquement (`docs:`, `test:`, `ci:`, `chore:`)
- [ ] Release (`dev` → `main`)

## Compatibilité

<!-- Rupture : qu'est-ce qui change pour l'utilisateur, et comment migrer ?
     Endpoints, paramètres d'API, variables d'environnement, format des messages Kafka...
     Sinon, écrivez « Aucun impact ». -->

## Tests

<!-- Tests ajoutés ou modifiés, et vérifications faites à la main (API, worker, Docker...). -->

## Revue de sécurité

<!-- Revue faite avec le serveur MCP `security-review` (voir AGENTS.md).
     Si le serveur n'était pas disponible, dites-le et collez le résultat de :
     security-review-ci scan-code . --project scanasservice --exclude .venv/ -->

- Rapport n° : …
- Prompt utilisé : `security-review` / `api-security-review` / `configuration-review` /
  `dependency-review` / `codebase-review`

| Finding | Sévérité | Suite donnée                                            |
| ------- | -------- | ------------------------------------------------------- |
|         |          | `fixed` / `accepted` / `false_positive` (justification) |

## Checklist

- [ ] Tests ajoutés ou mis à jour (`uv run pytest` passe)
- [ ] `uv run ruff check .` et `uv run ruff format --check .` passent
- [ ] `README.md` mis à jour si un endpoint ou une variable d'environnement change
- [ ] `uv.lock` régénéré (`uv lock`) si les dépendances de `pyproject.toml` changent
- [ ] Findings `critical` / `high` de la revue de sécurité corrigés, avec un test

<!-- Si une case est volontairement non cochée, expliquez pourquoi. -->
