import asyncio
import json
import logging
import signal
import sys

import httpx
import redis.asyncio as aioredis

from app.checker import MonitoringCheckRequest, perform_check
from app.config import settings

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("ncriptech.worker")

shutdown_event = asyncio.Event()


def _handle_signal(*_):
    logger.info("Shutdown signal received, draining worker...")
    shutdown_event.set()


async def post_result_to_laravel(client: httpx.AsyncClient, result_dict: dict) -> None:
    for attempt in range(1, 4):
        try:
            resp = await client.post(
                settings.LARAVEL_CALLBACK_URL,
                json=result_dict,
                headers={"X-Monitoring-Secret": settings.MONITORING_ENGINE_SECRET},
                timeout=10.0,
            )
            if resp.status_code < 300:
                return
            logger.warning("Laravel callback HTTP %s: %s", resp.status_code, resp.text)
        except Exception as exc:
            logger.warning("Laravel callback attempt %d failed: %s", attempt, exc)
        await asyncio.sleep(2 ** attempt)


async def process_job(semaphore: asyncio.Semaphore, http_client: httpx.AsyncClient, raw_payload: str) -> None:
    async with semaphore:
        try:
            data = json.loads(raw_payload)
            req = MonitoringCheckRequest(**data)
            result = await perform_check(req)
            await post_result_to_laravel(http_client, result.model_dump())
        except Exception as exc:
            logger.exception("Failed processing monitoring job: %s", exc)


async def run_worker() -> None:
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    redis_client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
    semaphore = asyncio.Semaphore(settings.MAX_CONCURRENT_CHECKS)
    tasks: set[asyncio.Task] = set()

    logger.info("Monitoring worker started. Listening on Redis key '%s'", settings.REDIS_QUEUE_KEY)

    async with httpx.AsyncClient() as http_client:
        while not shutdown_event.is_set():
            try:
                item = await redis_client.blpop(settings.REDIS_QUEUE_KEY, timeout=2)
                if item is None:
                    continue
                _, raw_payload = item
                task = asyncio.create_task(process_job(semaphore, http_client, raw_payload))
                tasks.add(task)
                task.add_done_callback(tasks.discard)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.error("Redis worker loop error: %s", exc)
                await asyncio.sleep(2)

    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    await redis_client.aclose()
    logger.info("Monitoring worker stopped cleanly.")


if __name__ == "__main__":
    try:
        asyncio.run(run_worker())
    except KeyboardInterrupt:
        sys.exit(0)
