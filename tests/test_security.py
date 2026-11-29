"""Tests of the security fixes (auth key, ClamAV verdict, webhook SSRF, Kafka TLS, uploads)."""

import socket
import ssl

import jwt
import pytest
from fastapi.testclient import TestClient

from app import const, utils, webhook
from app.api import app, is_owned_by, storage
from app.api import depends as api_depends
from app.clamav.clamav import parse_instream_response

OWNER = "a" * 64
OTHER = "b" * 64


@pytest.fixture
def anyio_backend():
    return "asyncio"


# ----------------- SECRET_KEY -----------------
def test_secret_key_is_not_a_known_default():
    assert const.SECRET_KEY != "secret"
    assert len(const.SECRET_KEY) >= 32


def test_token_signed_with_old_default_key_is_refused():
    forged = jwt.encode({"sub": "attacker"}, "secret", algorithm="HS256")
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(forged, const.SECRET_KEY, algorithms=[const.ALGORITHM])


# ----------------- ClamAV verdict -----------------
@pytest.mark.parametrize(
    ("response", "expected"),
    [
        ("stream: OK", ("CLEAN", None)),
        ("stream: OK\0", ("CLEAN", None)),
        ("stream: Eicar-Test-Signature FOUND", ("INFECTED", "Eicar-Test-Signature")),
        # A signature name containing "OK" must never be read as clean
        ("stream: Win.Trojan.OKbot-1 FOUND", ("INFECTED", "Win.Trojan.OKbot-1")),
        ("INSTREAM size limit exceeded. ERROR", ("ERROR", None)),
        ("stream: OK but unexpected", ("ERROR", None)),
        ("", ("ERROR", None)),
    ],
)
def test_parse_instream_response(response, expected):
    assert parse_instream_response(response) == expected


# ----------------- Webhook SSRF -----------------
@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/hook",
        "http://10.0.0.5/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/hook",
        "http://[::ffff:127.0.0.1]/hook",
        "ftp://example.com/hook",
        "http://user:pass@93.184.215.14/hook",
    ],
)
@pytest.mark.anyio
async def test_check_webhook_url_refuses_internal_targets(url):
    with pytest.raises(webhook.WebhookURLError):
        await webhook.check_webhook_url(url)


@pytest.mark.anyio
async def test_check_webhook_url_refuses_names_resolving_to_private(monkeypatch):
    async def fake_getaddrinfo(self, host, port, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.10", 0))]

    monkeypatch.setattr("asyncio.BaseEventLoop.getaddrinfo", fake_getaddrinfo)
    with pytest.raises(webhook.WebhookURLError):
        await webhook.check_webhook_url("https://internal.example.com/hook")


@pytest.mark.anyio
async def test_check_webhook_url_accepts_public_and_allowed_hosts(monkeypatch):
    await webhook.check_webhook_url("https://93.184.215.14/hook")
    monkeypatch.setattr(webhook, "WEBHOOK_ALLOWED_HOSTS", frozenset({"app.internal"}))
    await webhook.check_webhook_url("http://app.internal:8080/hook")


@pytest.mark.anyio
async def test_resolver_drops_private_addresses(monkeypatch):
    resolver = webhook.PublicOnlyResolver()

    async def fake_resolve(host, port=0, family=socket.AF_INET):
        return [
            {
                "hostname": host,
                "host": "10.1.2.3",
                "port": port,
                "family": family,
                "proto": 0,
                "flags": 0,
            }
        ]

    monkeypatch.setattr(resolver._inner, "resolve", fake_resolve)
    with pytest.raises(OSError):
        await resolver.resolve("rebind.example.com", 443)
    await resolver.close()


# ----------------- Kafka TLS -----------------
def test_kafka_tls_context_verifies_certificate_and_hostname(monkeypatch):
    monkeypatch.setattr(utils, "KAFKA_SECURITY_PROTOCOL", "SASL_SSL")
    params = utils.kafka_params()
    context = params["ssl_context"]
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert params["security_protocol"] == "SASL_SSL"


def test_kafka_protocol_is_not_downgraded_without_credentials(monkeypatch):
    monkeypatch.setattr(utils, "KAFKA_SECURITY_PROTOCOL", "SSL")
    monkeypatch.setattr(utils, "KAFKA_SASL_USERNAME", "")
    assert utils.kafka_params()["security_protocol"] == "SSL"


def test_kafka_plaintext_has_no_ssl_context(monkeypatch):
    monkeypatch.setattr(utils, "KAFKA_SECURITY_PROTOCOL", "PLAINTEXT")
    assert "ssl_context" not in utils.kafka_params()


# ----------------- API: ownership and upload limits -----------------
@pytest.fixture
def client():
    app.dependency_overrides[api_depends.protected] = lambda: "test-client"
    app.dependency_overrides[api_depends.current_owner] = lambda: OWNER
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


def test_owner_id_is_stable_and_opaque():
    first = api_depends.owner_id("client-id")
    assert first == api_depends.owner_id("client-id")
    assert first != api_depends.owner_id(api_depends.User(sub="client-id", name="x"))
    assert "client-id" not in first


def test_is_owned_by():
    assert is_owned_by({"owner": OWNER}, OWNER)
    assert not is_owned_by({"owner": OTHER}, OWNER)
    assert is_owned_by({}, OWNER)  # objects uploaded before owner tracking


def test_status_of_another_users_file_is_not_found(client, monkeypatch):
    async def metadata(key, bucket):
        return {"owner": OTHER, "originalfilename": "x.txt"}

    async def tags(key, bucket):
        return {"status": "CLEAN"}

    monkeypatch.setattr(storage, "async_get_s3_metadata", metadata)
    monkeypatch.setattr(storage, "async_get_s3_tags", tags)
    assert client.get("/v1/status/some-key").status_code == 404
    assert client.get("/v1/download/some-key?force=true").status_code == 404


def test_status_of_own_file(client, monkeypatch):
    async def metadata(key, bucket):
        return {"owner": OWNER, "originalfilename": "x.txt"}

    async def tags(key, bucket):
        return {"status": "CLEAN"}

    monkeypatch.setattr(storage, "async_get_s3_metadata", metadata)
    monkeypatch.setattr(storage, "async_get_s3_tags", tags)
    response = client.get("/v1/status/some-key")
    assert response.status_code == 200
    assert "owner" not in response.json()


def test_upload_stores_owner(client, monkeypatch):
    stored = {}

    async def create(key, bucket, metadata=None, body=b""):
        stored.update(metadata or {})

    monkeypatch.setattr(storage, "astnc_create_s3_file", create)
    response = client.post("/v1/upload", files={"file": ("a.txt", b"hello")})
    assert response.status_code == 200
    assert stored["Owner"] == OWNER


def test_upload_too_large_is_refused(client, monkeypatch):
    import app.api as api

    monkeypatch.setattr(api, "MAX_UPLOAD_SIZE", 10)
    response = client.post("/v1/upload", files={"file": ("a.txt", b"x" * 11)})
    assert response.status_code == 413


def test_upload_with_internal_webhook_is_refused(client):
    response = client.post(
        "/v1/upload",
        params={"scan-notification": "http://169.254.169.254/latest"},
        files={"file": ("a.txt", b"hello")},
    )
    assert response.status_code == 400


# ----------------- Client credentials -----------------
def test_client_credentials_are_checked(monkeypatch):
    import app.api as api

    monkeypatch.setattr(api, "CLIENT_ID", "client")
    monkeypatch.setattr(api, "CLIENT_SECRET", "s3cret")
    assert api.is_valid_client("client", "s3cret")
    assert not api.is_valid_client("client", "wrong")
    assert not api.is_valid_client("other", "s3cret")


def test_no_client_is_valid_when_none_is_configured(monkeypatch):
    import app.api as api

    monkeypatch.setattr(api, "CLIENT_ID", "")
    monkeypatch.setattr(api, "CLIENT_SECRET", "")
    assert not api.is_valid_client("", "")


# ----------------- ClamAV load balancing -----------------
@pytest.mark.anyio
async def test_select_best_host_returns_the_selected_host():
    from app.clamav.monitor import Monitor

    monitor = Monitor([("clamav-1", 3310), ("clamav-2", 3310)])
    # The last host is busy: the first one must be chosen, with its own host and port
    await monitor.mark_host_busy("clamav-2:3310")
    host, port, key = await monitor.select_best_host()
    assert (host, port, key) == ("clamav-1", 3310, "clamav-1:3310")
