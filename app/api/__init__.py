# main.py
import asyncio
import json
import secrets
import unicodedata
import uuid
from datetime import timedelta
from typing import Annotated, Literal

from fastapi import (
    APIRouter,
    FastAPI,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from fastapi.params import Depends
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, HttpUrl, ValidationError

from ..const import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    CLIENT_ID,
    CLIENT_SECRET,
    LOGIN_MAX_FAILURES,
    LOGIN_WINDOW_SECONDS,
    MAX_UPLOAD_SIZE,
    S3_ACCESS_KEY,
    S3_BUCKET,
    S3_ENDPOINT,
    S3_SCAN_QUARANTINE,
    S3_SCAN_RESULT,
    S3_SECRET_KEY,
    VERSION,
)
from ..logging import getLogger
from ..models import BucketResponse, ScanResponse
from ..storage import S3Storage, S3Tags
from ..webhook import WebhookURLError, check_webhook_url
from .depends import create_access_token, current_owner, protected
from .security import BodySizeLimitMiddleware, LoginThrottle, content_disposition

logger = getLogger("api")
login_throttle = LoginThrottle(LOGIN_MAX_FAILURES, LOGIN_WINDOW_SECONDS)
storage = S3Storage(S3_ENDPOINT, S3_ACCESS_KEY, S3_SECRET_KEY)

# Room for the multipart envelope and the other form fields around the file
MULTIPART_OVERHEAD = 1024 * 1024


def _too_large() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
        detail=f"File too large (max: {MAX_UPLOAD_SIZE} bytes)",
    )


def is_owned_by(metadata: dict, owner: str) -> bool:
    """True if the object belongs to the caller.

    Objects uploaded before owner tracking have no owner and stay readable by key.
    """
    stored = metadata.get("owner")
    return stored is None or stored == owner


def is_valid_client(client_id: str, client_secret: str) -> bool:
    """Check client credentials in constant time; refuse all when none are configured."""
    if not (CLIENT_ID and CLIENT_SECRET):
        return False
    id_ok = secrets.compare_digest(client_id.encode(), CLIENT_ID.encode())
    secret_ok = secrets.compare_digest(client_secret.encode(), CLIENT_SECRET.encode())
    return id_ok and secret_ok


class ErrorResponse(BaseModel):
    detail: str
    code: int


app = FastAPI(
    title="ScanAV as Service (SAVaS) - API",
    description=(
        "This API allows you to submit a file to a ClamAV antivirus engine and retrieve the result."
    ),
    root_path="/api",
    version=VERSION,
)


def _max_body_size() -> int:
    """Largest request body accepted: the upload limit plus the multipart envelope."""
    return MAX_UPLOAD_SIZE + MULTIPART_OVERHEAD


app.add_middleware(
    BodySizeLimitMiddleware,
    max_body_size=_max_body_size,
    detail=lambda: f"File too large (max: {MAX_UPLOAD_SIZE} bytes)",
)


@app.exception_handler(ValidationError)
async def validation_exception_handler(request: Request, exc: ValidationError):
    detail = "; ".join([f"{err['loc']}: {err['msg']}" for err in exc.errors()])
    return JSONResponse(status_code=422, content={"status": 422, "detail": detail})


@app.post("/token", include_in_schema=False)
async def login(request: Request, form_data: Annotated[OAuth2PasswordRequestForm, Depends()]):
    client = request.client.host if request.client else "unknown"
    retry_after = login_throttle.retry_after(client)
    if retry_after:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed logins, try again later",
            headers={"Retry-After": str(retry_after)},
        )
    if not is_valid_client(form_data.username, form_data.password):
        login_throttle.record_failure(client)
        logger.warning("Failed login from %s", client)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Basic"},
        )
    login_throttle.reset(client)

    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": form_data.username}, expires_delta=access_token_expires
    )

    return {"access_token": access_token, "token_type": "bearer"}


@app.get("/health", status_code=status.HTTP_204_NO_CONTENT)
async def hearbeat():
    """Hearbeat url."""
    pass


v1_router = APIRouter(prefix="/v1", dependencies=[Depends(protected)])

responses = {
    422: {"model": ErrorResponse, "description": "Validation Error"},
    503: {"model": ErrorResponse, "description": "Service Unavailable"},
}


@v1_router.post(
    "/upload",
    responses={
        **responses,
        400: {"model": ErrorResponse, "description": "Bad Request"},
    },
)
async def upload_file_to_scan(
    file: UploadFile,
    owner: Annotated[str, Depends(current_owner)],
    scan_notification: Annotated[
        HttpUrl | None,
        Query(alias="scan-notification", description="Webhook url", max_length=128),
    ] = None,
) -> ScanResponse:
    """Upload file to scan."""
    key = str(uuid.uuid4())

    def normalize_ascii(value: str) -> str:
        return unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode("ascii")

    if scan_notification and len(scan_notification) > 128:
        raise HTTPException(status_code=503, detail="Webhook url: length exceeded (max: 128)")
    if scan_notification:
        try:
            await check_webhook_url(str(scan_notification))
        except WebhookURLError as e:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e)) from e

    if file.size is not None and file.size > MAX_UPLOAD_SIZE:
        raise _too_large()
    data = await file.read(MAX_UPLOAD_SIZE + 1)
    if len(data) > MAX_UPLOAD_SIZE:
        raise _too_large()

    try:
        if filename := file.filename:
            metadata = {"OriginalFilename": normalize_ascii(filename), "Owner": owner}
            if scan_notification:
                metadata = {**metadata, "Webhook": str(scan_notification)}
            await storage.astnc_create_s3_file(key, S3_BUCKET, metadata, data)
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Filename is required",
            )
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("S3 put_object failed")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Storage unavailable",
        ) from e

    return ScanResponse(
        key=key,
        bucket=S3_BUCKET,
        webhook=str(scan_notification) if scan_notification else None,
        originalfilename=file.filename,
    )


@v1_router.get(
    "/download/{key}",
    responses={
        200: {
            "description": "File downloaded successfully",
            "content": {"application/octet-stream": {}},
        },
        208: {"model": ErrorResponse, "description": "File is pending scan"},
        402: {"model": ErrorResponse, "description": "File not clean"},
        404: {"model": ErrorResponse, "description": "File not found"},
        **responses,
    },
)
async def download_scanned_file(
    key: str,
    owner: Annotated[str, Depends(current_owner)],
    force: bool = False,
) -> StreamingResponse:
    """Download scanned file by ID if clean or force is True."""
    result = await scan_status(key, owner)
    if result.status == "PENDING":
        raise HTTPException(
            status_code=status.HTTP_208_ALREADY_REPORTED, detail="File is pending scan"
        )
    if result.status != "CLEAN" and not force:
        raise HTTPException(status_code=status.HTTP_402_PAYMENT_REQUIRED, detail=f"{result.status}")

    try:
        metadata = await storage.async_get_s3_metadata(result.key, S3_BUCKET)
        filename = metadata.get("originalfilename", "unknown_name")

        headers = {"Content-Disposition": content_disposition(filename)}
        return StreamingResponse(
            storage.async_stream_s3_file(result.key, S3_BUCKET),
            media_type="application/octet-stream",
            headers=headers,
        )

    except Exception as e:
        logger.exception("Download error (%s)", e)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="File not found or storage unavailable",
        ) from e


@v1_router.get(
    "/status/{key}",
    responses={
        404: {"model": ErrorResponse, "description": "File not found"},
        **responses,
    },
)
async def scan_status(key: str, owner: Annotated[str, Depends(current_owner)]) -> ScanResponse:
    """Fetch scan result by ID."""

    tags = {}
    orig_key = key
    for item in [S3_BUCKET, S3_SCAN_RESULT, S3_SCAN_QUARANTINE]:
        if item in [S3_SCAN_RESULT, S3_SCAN_QUARANTINE]:
            key = f"{item}/{orig_key}"

        try:
            metadata = await storage.async_get_s3_metadata(key, S3_BUCKET)
            if not is_owned_by(metadata, owner):
                # Same answer as a missing file: do not reveal other users' files
                break
            tags = await storage.async_get_s3_tags(key, S3_BUCKET)

            return ScanResponse(
                key=key,
                bucket=S3_BUCKET,
                originalfilename=metadata.get("originalfilename"),
                webhook=metadata.get("webhook"),
                **tags,
            )
        except Exception:
            pass

    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")


@v1_router.get("/monitor/{type}")
async def clamav_monitor(
    type: Literal["clamav", "bucket"],
    owner: Annotated[str, Depends(current_owner)],
) -> dict | list[BucketResponse] | None:
    """Monitor loadbalancing."""
    try:
        if type == "clamav":
            return await _get_last_stats_message()
        elif type == "bucket":
            # Only the files uploaded by the caller
            return await storage.async_browse_s3_bucket(S3_BUCKET, owner=owner)
        else:
            raise HTTPException()
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Monitor error")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Monitor unavailable",
        ) from e


@app.webhooks.post("scan-notification")
async def scan_notification(body: ScanResponse):
    """
    When a new user subscribes to your service we'll send you a POST request with this
    data to the URL that you register for the event `scan-notification`.
    """


async def _get_last_stats_message() -> dict | None:
    """Get last message from Kafka topic."""
    metadata = {"lock-id": "clamav-scan-ask"}
    last_stats_message = {}

    await storage.astnc_create_s3_file("stats/_last_stats", S3_BUCKET, metadata)

    tags = S3Tags.from_dict({"status": "ASKED"})
    await storage.async_set_s3_tags("stats/_last_stats", S3_BUCKET, tags)

    async def _check():
        """Wait until S3 tag status becomes DONE."""
        while True:
            tags = await storage.async_get_s3_tags("stats/_last_stats", S3_BUCKET)
            if tags.get("status") == "DONE":
                return
            await asyncio.sleep(0.2)

    try:
        await asyncio.wait_for(_check(), timeout=5)
    except TimeoutError as e:
        raise HTTPException(500, "Timeout waiting for last stats message") from e

    for msg in ["stats/monitor_stats.json", "stats/clamav_counters.json"]:
        if content := await storage.async_get_s3_file(msg, S3_BUCKET):
            r = json.loads(content.decode("utf-8"))
            logger.info("Last stats message: %s", r)
            last_stats_message.update(r)

    return last_stats_message


app.include_router(v1_router)
