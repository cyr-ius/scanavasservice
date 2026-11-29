#!/usr/bin/env python3
"""Send a demo file to the API and wait for its scan result.

Usage: uv run python demo/upload.py {clean,infected,<path>}

The API (and the worker) must be running, for example with the "Execute - API + Runtime"
launch configuration. Reads API_URL (default http://localhost:8000/api), CLIENT_ID and
CLIENT_SECRET from the environment.
"""

import argparse
import asyncio
import logging
import os
import sys
import time
from pathlib import Path

import aiohttp

DEMO_DIR = Path(__file__).parent
SAMPLES = {
    "clean": DEMO_DIR / "test_upload.txt",
    "infected": DEMO_DIR / "test_upload.com",  # EICAR test file
}
POLL_INTERVAL = 1.0  # seconds
POLL_TIMEOUT = 120.0  # seconds

logger = logging.getLogger("demo")


async def get_token(session: aiohttp.ClientSession, api_url: str) -> str:
    """Exchange CLIENT_ID / CLIENT_SECRET for an access token."""
    client_id = os.getenv("CLIENT_ID", "")
    client_secret = os.getenv("CLIENT_SECRET", "")
    if not (client_id and client_secret):
        raise RuntimeError("CLIENT_ID and CLIENT_SECRET must be set")
    form = {"username": client_id, "password": client_secret}
    async with session.post(f"{api_url}/token", data=form) as resp:
        if resp.status != 200:
            raise RuntimeError(f"Authentication failed ({resp.status})")
        return (await resp.json())["access_token"]


async def upload(session: aiohttp.ClientSession, api_url: str, path: Path) -> str:
    """Upload the file and return its key."""
    form = aiohttp.FormData()
    form.add_field("file", path.read_bytes(), filename=path.name)
    async with session.post(f"{api_url}/v1/upload", data=form) as resp:
        if resp.status != 200:
            raise RuntimeError(f"Upload failed ({resp.status}): {await resp.text()}")
        return (await resp.json())["key"]


async def wait_result(session: aiohttp.ClientSession, api_url: str, key: str) -> dict:
    """Poll the scan status until it is no longer PENDING."""
    deadline = time.monotonic() + POLL_TIMEOUT
    while time.monotonic() < deadline:
        async with session.get(f"{api_url}/v1/status/{key}") as resp:
            if resp.status == 200:
                result = await resp.json()
                if result["status"] != "PENDING":
                    return result
            elif resp.status != 404:  # 404: not yet visible in the bucket
                raise RuntimeError(f"Status failed ({resp.status}): {await resp.text()}")
        await asyncio.sleep(POLL_INTERVAL)
    raise TimeoutError(f"No result after {POLL_TIMEOUT:.0f}s: is the worker running?")


async def run(sample: str) -> int:
    """Upload the sample, wait for the result and return the exit code."""
    path = SAMPLES.get(sample, Path(sample))
    api_url = os.getenv("API_URL", "http://localhost:8000/api").rstrip("/")

    async with aiohttp.ClientSession() as session:
        token = await get_token(session, api_url)
        session.headers["Authorization"] = f"Bearer {token}"

        key = await upload(session, api_url, path)
        logger.info("Uploaded %s (key %s), waiting for the scan...", path.name, key)

        result = await wait_result(session, api_url, key)
        logger.info(
            "%s -> %s (infos: %s, instance: %s, %.2fs)",
            path.name,
            result["status"],
            result.get("infos"),
            result.get("instance"),
            result.get("duration") or 0,
        )
    return 0 if result["status"] in ("CLEAN", "INFECTED") else 1


def main() -> int:
    """Parse the arguments and run the demo."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("sample", help="clean, infected or the path of a file to scan")
    args = parser.parse_args()
    try:
        return asyncio.run(run(args.sample))
    except (aiohttp.ClientError, OSError, RuntimeError, TimeoutError) as e:
        logger.error("Demo failed: %s", e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
