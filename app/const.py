"""Constants."""

import logging
import os
import secrets

from .helpers import parse_hosts

# General configuration
LIB_LOG_LEVEL = os.getenv("LIB_LOG_LEVEL", "WARNING").upper()
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
MAX_CONCURRENT_SCANS = int(os.getenv("MAX_CONCURRENT_SCANS", 10))
RESULT_TO_KAFKA_TOPIC = os.getenv("RESULT_TO_KAFKA_TOPIC", "false").lower() == "true"
SECRET_KEY = os.getenv("SECRET_KEY", "")
if not SECRET_KEY:
    # Never sign tokens with a well-known key: fall back to a random key per process.
    # Tokens are then invalidated on restart and not shared between instances.
    SECRET_KEY = secrets.token_urlsafe(64)
    logging.getLogger(__name__).warning(
        "SECRET_KEY is not set: using a random key, tokens will not survive a restart"
    )
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", 30))


# Scan retry configuration
DELAY = float(os.getenv("DELAY", 20))  # seconds
RETRY = int(os.getenv("RETRY", 3))

# Kafka configuration
KAFKA_SERVERS = os.getenv("KAFKA_SERVERS", "kafka:9092").split(",")
KAFKA_TOPIC = os.getenv("KAFKA_TOPIC", "files_to_scan")
KAFKA_TOPIC_RSLT = os.getenv("KAFKA_TOPIC_RSLT", KAFKA_TOPIC)
KAFKA_LOG_RETENTION_MS = int(os.getenv("KAFKA_LOG_RETENTION_MS", 86400000))
KAFKA_SECURITY_PROTOCOL = os.getenv("KAFKA_SECURITY_PROTOCOL", "PLAINTEXT")
KAFKA_SASL_MECHANISM = os.getenv("KAFKA_SASL_MECHANISM", "PLAIN")
KAFKA_SASL_USERNAME = os.getenv("KAFKA_SASL_USERNAME", "")
KAFKA_SASL_PASSWORD = os.getenv("KAFKA_SASL_PASSWORD", "")

# Kafka TLS configuration: certificates and host names are always verified.
# KAFKA_SSL_CAFILE trusts a private CA (self-signed broker certificates).
KAFKA_SSL_CAFILE = os.getenv("KAFKA_SSL_CAFILE", "") or None
for _var in ("SSL_CHECK_HOSTNAME", "SSL_VERIFY_MODE"):
    if os.getenv(_var, "").lower() == "false":
        logging.getLogger(__name__).warning(
            "%s=false is no longer supported: TLS certificates and host names are "
            "always verified (use KAFKA_SSL_CAFILE for a private CA)",
            _var,
        )

# Upload and webhook configuration
MAX_UPLOAD_SIZE = int(os.getenv("MAX_UPLOAD_SIZE", 100 * 1024 * 1024))  # bytes
WEBHOOK_TIMEOUT = float(os.getenv("WEBHOOK_TIMEOUT", 10))  # seconds
# Hosts trusted for webhooks even when they resolve to a private address
WEBHOOK_ALLOWED_HOSTS = frozenset(
    h.strip().lower().rstrip(".")
    for h in os.getenv("WEBHOOK_ALLOWED_HOSTS", "").split(",")
    if h.strip()
)

# S3 configuration
# No default credentials: when unset, botocore falls back to its credential chain
# (AWS_* variables, profile, instance role).
S3_ACCESS_KEY = os.getenv("S3_ACCESS_KEY") or None
S3_BUCKET = os.getenv("S3_BUCKET", "scans")
S3_ENDPOINT = os.getenv("S3_ENDPOINT_URL", "http://minio:9000")
S3_SCAN_QUARANTINE = os.getenv("S3_SCAN_QUARANTINE", "quarantine")
S3_SCAN_RESULT = os.getenv("S3_SCAN_RESULT", "processed")
S3_SECRET_KEY = os.getenv("S3_SECRET_KEY") or None

# ClamAV configuration
CLAMD_CNX_TIMEOUT = float(os.getenv("CLAMD_CNX_TIMEOUT", 120))
CLAMD_HOSTS = parse_hosts(os.getenv("CLAMD_HOSTS", "clamav:3310"))
CLAMD_CHUNK_SIZE = int(os.getenv("CLAMD_CHUNK_SIZE", 1024 * 4))

# Monitor configuration for scan servers
BUSY_WEIGHT = float(os.getenv("BUSY_WEIGHT", 1.0))
FAILURE_WEIGHT = float(os.getenv("FAILURE_WEIGHT", 5.0))
COOLDOWN_THRESHOLD = int(os.getenv("COOLDOWN_THRESHOLD", 3))  # failures before cooldown
COOLDOWN_SECONDS = float(os.getenv("COOLDOWN_SECONDS", 60))  # cooldown duration
EMA_ALPHA = float(os.getenv("EMA_ALPHA", 0.2))  # exponential moving average alpha for avg times


# OIDC configuration
OIDC_ISSUER = os.getenv("OIDC_ISSUER", "")
OIDC_JWKS_URL = os.getenv("OIDC_JWKS_URL", "")

CLIENT_ID = os.getenv("CLIENT_ID", "")
CLIENT_SECRET = os.getenv("CLIENT_SECRET", "")
CLIENT_SCOPES = os.getenv("CLIENT_SCOPES", "openid,profile,email,groups").split(",")

# Failed logins on /api/token allowed per client address in the window (0 disables the limit)
LOGIN_MAX_FAILURES = int(os.getenv("LOGIN_MAX_FAILURES", 5))
LOGIN_WINDOW_SECONDS = float(os.getenv("LOGIN_WINDOW_SECONDS", 300))

# Application version
VERSION = os.getenv("VERSION", "0.0.0")
