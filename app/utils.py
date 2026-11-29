"""Utils for the application."""

import ssl
from typing import Any

from .const import (
    KAFKA_SASL_MECHANISM,
    KAFKA_SASL_PASSWORD,
    KAFKA_SASL_USERNAME,
    KAFKA_SECURITY_PROTOCOL,
    KAFKA_SERVERS,
    KAFKA_SSL_CAFILE,
)

TLS_PROTOCOLS = ("SSL", "SASL_SSL")
SASL_PROTOCOLS = ("SASL_PLAINTEXT", "SASL_SSL")


def _ssl_context() -> ssl.SSLContext:
    """Create a verifying SSL context (certificate and host name) for Kafka."""
    context = ssl.create_default_context(cafile=KAFKA_SSL_CAFILE)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def kafka_params() -> dict[str, Any]:
    """Return Kafka connection parameters."""
    protocol = KAFKA_SECURITY_PROTOCOL.upper()
    params: dict[str, Any] = {
        "bootstrap_servers": KAFKA_SERVERS,
        "security_protocol": protocol,
    }
    if protocol in TLS_PROTOCOLS:
        params["ssl_context"] = _ssl_context()
    if protocol in SASL_PROTOCOLS:
        params["sasl_mechanism"] = KAFKA_SASL_MECHANISM or "PLAIN"
        params["sasl_plain_username"] = KAFKA_SASL_USERNAME or None
        params["sasl_plain_password"] = KAFKA_SASL_PASSWORD or None
    return params
