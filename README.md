# ScanAV as Service (SAVaS)

Antivirus scanning of files as a service, built on [ClamAV](https://www.clamav.net/), Kafka and
S3 storage (MinIO).

📖 **Documentation:** <https://cyr-ius.github.io/scanavasservice/>

## Features

- Submit a file through the REST API, or drop it straight into an S3 bucket.
- Scan results stored as S3 object tags, readable through the API, sent to a webhook or
  published to Kafka.
- Clean files moved to `processed/`, infected files to `quarantine/`.
- Adaptive load balancing across several `clamd` instances, with cooldown of failing ones.
- Horizontal scaling: scanners form a Kafka consumer group.
- Hardened by default: OIDC or client-credential authentication, per-caller file isolation,
  upload size limit, SSRF-protected webhooks, verified Kafka TLS, non-root image.

## How it works

```mermaid
flowchart LR
    C[Client] -->|upload| A[API]
    A --> S[(S3 bucket)]
    S -->|put event| K[[Kafka]]
    K --> W[Worker]
    W -->|INSTREAM| AV[clamd]
    W -->|tags, processed/ or quarantine/| S
    W -.->|result| H[Webhook / Kafka]
```

The image runs two components: the **API** (`uvicorn app.api:app`, port 8000) and the
**worker** (`python -m app`), which consumes the Kafka topic and scans the files.

## Quick start

Requirements: Docker with Docker Compose.

1. Set the secrets (in your shell or in a `.env` file next to the Compose file):

   ```bash
   export CLIENT_ID=demo
   export CLIENT_SECRET="$(openssl rand -base64 32)"
   export SECRET_KEY="$(openssl rand -base64 64 | tr -d '\n')"
   ```

2. Start the example stack (Kafka, MinIO, two ClamAV instances and the scanner):

   ```bash
   docker compose -f examples/docker/docker-compose.yaml up --build -d
   ```

   ClamAV downloads its signatures on first start: allow a minute or two. The API listens on
   `127.0.0.1:8000`.

3. Scan a file:

   ```bash
   TOKEN=$(curl -s -X POST http://localhost:8000/api/token \
     -d "username=$CLIENT_ID" -d "password=$CLIENT_SECRET" | jq -r .access_token)

   KEY=$(curl -s -X POST http://localhost:8000/api/v1/upload \
     -H "Authorization: Bearer $TOKEN" -F "file=@./sample.pdf" | jq -r .key)

   curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/v1/status/$KEY | jq
   ```

   The status is `PENDING` until the scan ends, then `CLEAN`, `INFECTED` or `ERROR`. Use
   `demo/test_upload.com` (EICAR test file) to try a detection.

4. Download a clean file:

   ```bash
   curl -H "Authorization: Bearer $TOKEN" -o scanned.pdf \
     http://localhost:8000/api/v1/download/$KEY
   ```

The interactive API documentation is at <http://localhost:8000/api/docs>.

> [!WARNING]
> The example stack uses the MinIO root credentials (`minioadmin`) and an unauthenticated Kafka.
> It is meant for a local test only: see the
> [deployment guide](https://cyr-ius.github.io/scanavasservice/demarrage/deploiement/).

## Configuration

Everything is configured through environment variables. The main ones:

| Variable                         | Purpose                                                |
| -------------------------------- | ------------------------------------------------------ |
| `KAFKA_SERVERS`, `KAFKA_TOPIC`   | Kafka brokers and topic of the S3 put events           |
| `S3_ENDPOINT_URL`, `S3_BUCKET`   | S3 endpoint and bucket of the files to scan            |
| `S3_ACCESS_KEY`, `S3_SECRET_KEY` | S3 credentials                                         |
| `CLAMD_HOSTS`                    | `clamd` instances (`host:port`, comma separated)       |
| `CLIENT_ID`, `CLIENT_SECRET`     | Client credentials of the API                          |
| `SECRET_KEY`                     | Signing key of the API tokens (same on every instance) |
| `OIDC_ISSUER`, `OIDC_JWKS_URL`   | Optional OIDC identity provider                        |

See the [full list of variables](https://cyr-ius.github.io/scanavasservice/configuration/variables/)
with their defaults.

## Development

The repository ships a devcontainer (`.devcontainer/`) that starts Kafka, MinIO and ClamAV.
Outside of it, install Python 3.15 and [uv](https://docs.astral.sh/uv/):

```bash
uv sync --extra dev
uv run python -m app                              # worker
uv run uvicorn app.api:app --port 8000 --reload   # API
uv run pytest && uv run ruff check . && uv run ruff format --check .
uv run --extra docs mkdocs serve -a 127.0.0.1:8001   # documentation preview
```

In the devcontainer, start the **Execute - API + Runtime** launch configuration, then run the
**Demo - upload a file to scan** task to send a clean or an infected (EICAR) file and see its
verdict. The devcontainer sets development-only API credentials (`CLIENT_ID=dev`).

Commits follow [Conventional Commits](https://www.conventionalcommits.org/); releases are made
by Release Please.

## Security

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
