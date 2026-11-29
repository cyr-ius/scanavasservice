# Security policy of ScanAV as Service

ScanAV as Service scans untrusted files: a vulnerability in it is treated as a blocking bug.

## Supported versions

Security fixes are made on the latest released version (the latest `X.Y.Z` tag, published as
a Docker image on `ghcr.io/cyr-ius/scanasservice`). Upgrade to it before reporting a problem
found on an older one.

## Reporting a vulnerability

Do **not** open a public issue, pull request or discussion for a vulnerability.

Report it privately with GitHub's
[private vulnerability reporting](https://github.com/cyr-ius/scanavasservice/security/advisories/new)
(**Security** tab of the repository, **Report a vulnerability**). Include:

- the affected version or commit and how it is deployed (Docker image, Docker Compose,
  Kubernetes, source);
- the steps to reproduce, or a proof of concept;
- the impact you expect (file read or changed, scan verdict bypassed, authentication bypassed,
  request sent to an internal address, code executed...).

Never include a real token, password or private key: use test values.

## What happens next

- An acknowledgement within 7 days.
- An assessment, then a fix and a release, coordinated with you. A GitHub security advisory
  (with a CVE when relevant) is published with the release, crediting you unless you ask
  otherwise.
- Please keep the vulnerability private until the advisory is published.

## Vulnerable dependencies

Dependabot checks the Python dependencies (`uv.lock`), the GitHub Actions and the Docker images
every week. When a public advisory affects a dependency of a released version, the maintainers
fix it within these delays, counted from the day the advisory or its Dependabot alert is
published:

| Severity    | Maximum delay to fix and release |
| ----------- | -------------------------------- |
| critical    | 7 days                           |
| high        | 30 days                          |
| medium, low | next regular release             |

## Scope

In scope: the Python application (API and scanner worker), the Docker image and the deployment
examples of this repository.

Out of scope: the detection rate of ClamAV itself (signatures are maintained by the ClamAV
project), vulnerabilities of third-party dependencies already published in a public advisory
(Dependabot proposes their updates), the development container (`.devcontainer/`, local use
only) and deployments that disable the documented protections (for example webhook hosts added
to `WEBHOOK_ALLOWED_HOSTS`, or Kafka and MinIO exposed without authentication).
