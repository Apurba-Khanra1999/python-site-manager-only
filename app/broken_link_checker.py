from __future__ import annotations

import asyncio
from collections import defaultdict, deque
from datetime import datetime, timezone
from html.parser import HTMLParser
import time
from urllib.parse import urldefrag, urljoin, urlparse

import httpx
from pydantic import BaseModel, Field


class BrokenLinkScanRequest(BaseModel):
    url: str
    max_pages: int = Field(default=20, ge=1, le=50)
    timeout_seconds: int = Field(default=8, ge=2, le=20)
    check_external: bool = True


class BrokenLinkItemResult(BaseModel):
    source_page: str
    target_url: str
    anchor_text: str | None = None
    status_code: int
    is_external: bool
    error_type: str
    error_message: str | None = None


class AffectedPageResult(BaseModel):
    page_url: str
    broken_count: int
    status_codes: list[int]


class BrokenLinkSummary(BaseModel):
    status_404: int = 0
    status_403: int = 0
    status_500: int = 0
    other_4xx: int = 0
    other_5xx: int = 0
    network_error: int = 0
    internal_broken: int = 0
    external_broken: int = 0
    affected_pages_count: int = 0


class BrokenLinkScanResult(BaseModel):
    url: str
    pages_crawled: int
    total_links_checked: int
    broken_links_count: int
    summary: BrokenLinkSummary
    affected_pages: list[AffectedPageResult]
    broken_links: list[BrokenLinkItemResult]
    scanned_at: str
    duration_ms: int


class _AnchorParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._in_anchor = False
        self._current_href: str | None = None
        self._text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        attr_map = {k.lower(): v for k, v in attrs}
        href = attr_map.get("href")
        if href:
            self._in_anchor = True
            self._current_href = href.strip()
            self._text_parts = []

    def handle_data(self, data: str) -> None:
        if self._in_anchor:
            self._text_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._in_anchor:
            text = " ".join("".join(self._text_parts).split()).strip()
            if self._current_href:
                self.links.append((self._current_href, text[:160]))
            self._in_anchor = False
            self._current_href = None
            self._text_parts = []


def _normalize_host(netloc: str) -> str:
    host = netloc.lower().split(":")[0]
    return host[4:] if host.startswith("www.") else host


def _classify_error(status_code: int) -> str:
    if status_code == 404:
        return "404"
    if status_code == 403:
        return "403"
    if status_code == 500:
        return "500"
    if 400 <= status_code < 500:
        return "4xx"
    if 500 <= status_code < 600:
        return "5xx"
    return "network_error"


def _is_skippable_href(href: str) -> bool:
    lower = href.lower()
    return (
        not href
        or lower.startswith("#")
        or lower.startswith("mailto:")
        or lower.startswith("tel:")
        or lower.startswith("javascript:")
        or lower.startswith("data:")
    )


async def _check_single_url(
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    target_url: str,
) -> tuple[int, str | None]:
    async with semaphore:
        try:
            resp = await client.head(target_url)
            if resp.status_code in (400, 403, 405, 501):
                resp = await client.get(target_url)
            if resp.status_code >= 400:
                return resp.status_code, f"HTTP {resp.status_code} {resp.reason_phrase}".strip()
            return resp.status_code, None
        except httpx.TimeoutException:
            return 0, "Request timed out"
        except httpx.ConnectError as exc:
            return 0, f"Connection failed: {str(exc)[:140]}"
        except httpx.HTTPError as exc:
            return 0, f"HTTP error: {str(exc)[:140]}"


async def scan_broken_links(payload: BrokenLinkScanRequest) -> BrokenLinkScanResult:
    started = time.perf_counter()
    start_url, _ = urldefrag(payload.url.strip())
    parsed_start = urlparse(start_url)
    if not parsed_start.scheme:
        start_url = f"https://{start_url}"
        parsed_start = urlparse(start_url)

    base_host = _normalize_host(parsed_start.netloc)
    headers = {
        "User-Agent": "NcriptechSiteMonitor/1.0 (+BrokenLinkScanner)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    visited_pages: set[str] = set()
    page_statuses: dict[str, tuple[int, str | None]] = {}
    queue: deque[tuple[str, str]] = deque([(start_url, start_url)])
    discovered_edges: list[tuple[str, str, str | None, bool]] = []
    seen_edges: set[tuple[str, str]] = set()

    timeout = httpx.Timeout(payload.timeout_seconds, connect=min(5.0, float(payload.timeout_seconds)))

    async with httpx.AsyncClient(
        follow_redirects=True,
        timeout=timeout,
        headers=headers,
        verify=True,
    ) as client:
        while queue and len(visited_pages) < payload.max_pages:
            current_url, referer_url = queue.popleft()
            if current_url in visited_pages:
                continue
            visited_pages.add(current_url)

            try:
                resp = await client.get(current_url)
                status_code = resp.status_code
                err_msg = f"HTTP {status_code} {resp.reason_phrase}".strip() if status_code >= 400 else None
                page_statuses[current_url] = (status_code, err_msg)

                if status_code >= 400:
                    edge_key = (referer_url, current_url)
                    if current_url != start_url and edge_key not in seen_edges:
                        seen_edges.add(edge_key)
                        discovered_edges.append((referer_url, current_url, None, False))
                    continue

                content_type = resp.headers.get("content-type", "").lower()
                if "text/html" not in content_type and "application/xhtml" not in content_type:
                    continue

                parser = _AnchorParser()
                parser.feed(resp.text)

                for raw_href, anchor_text in parser.links:
                    if _is_skippable_href(raw_href):
                        continue
                    resolved = urljoin(str(resp.url), raw_href)
                    clean_url, _ = urldefrag(resolved)
                    parsed_target = urlparse(clean_url)
                    if parsed_target.scheme not in ("http", "https") or not parsed_target.netloc:
                        continue

                    target_host = _normalize_host(parsed_target.netloc)
                    is_external = target_host != base_host
                    if is_external and not payload.check_external:
                        continue

                    edge_key = (current_url, clean_url)
                    if edge_key not in seen_edges:
                        seen_edges.add(edge_key)
                        discovered_edges.append(
                            (current_url, clean_url, anchor_text or None, is_external)
                        )

                    if (
                        not is_external
                        and clean_url not in visited_pages
                        and len(visited_pages) + len(queue) < payload.max_pages * 3
                    ):
                        queue.append((clean_url, current_url))

            except httpx.TimeoutException:
                page_statuses[current_url] = (0, "Page request timed out")
            except httpx.ConnectError as exc:
                page_statuses[current_url] = (0, f"Connection failed: {str(exc)[:140]}")
            except httpx.HTTPError as exc:
                page_statuses[current_url] = (0, f"HTTP error: {str(exc)[:140]}")

        unique_targets = {target for (_, target, _, _) in discovered_edges if target not in page_statuses}
        semaphore = asyncio.Semaphore(10)

        async def check_and_store(url_to_check: str) -> tuple[str, tuple[int, str | None]]:
            return url_to_check, await _check_single_url(client, semaphore, url_to_check)

        if unique_targets:
            results = await asyncio.gather(*(check_and_store(u) for u in unique_targets))
            for checked_url, outcome in results:
                page_statuses[checked_url] = outcome

    broken_links: list[BrokenLinkItemResult] = []
    affected_map: dict[str, set[int]] = defaultdict(set)
    affected_counts: dict[str, int] = defaultdict(int)
    summary = BrokenLinkSummary()

    # If the root start URL itself failed, record it cleanly
    start_status, start_err = page_statuses.get(start_url, (200, None))
    if start_status == 0 or start_status >= 400:
        err_type = _classify_error(start_status)
        broken_links.append(
            BrokenLinkItemResult(
                source_page=start_url,
                target_url=start_url,
                anchor_text="Entry URL",
                status_code=start_status,
                is_external=False,
                error_type=err_type,
                error_message=start_err,
            )
        )
        affected_map[start_url].add(start_status)
        affected_counts[start_url] += 1

    for source_page, target_url, anchor_text, is_external in discovered_edges:
        status_code, err_msg = page_statuses.get(target_url, (200, None))
        if status_code == 0 or status_code >= 400:
            err_type = _classify_error(status_code)
            broken_links.append(
                BrokenLinkItemResult(
                    source_page=source_page,
                    target_url=target_url,
                    anchor_text=anchor_text,
                    status_code=status_code,
                    is_external=is_external,
                    error_type=err_type,
                    error_message=err_msg,
                )
            )
            affected_map[source_page].add(status_code)
            affected_counts[source_page] += 1

    for item in broken_links:
        if item.status_code == 404:
            summary.status_404 += 1
        elif item.status_code == 403:
            summary.status_403 += 1
        elif item.status_code == 500:
            summary.status_500 += 1
        elif 400 <= item.status_code < 500:
            summary.other_4xx += 1
        elif 500 <= item.status_code < 600:
            summary.other_5xx += 1
        else:
            summary.network_error += 1

        if item.is_external:
            summary.external_broken += 1
        else:
            summary.internal_broken += 1

    affected_pages = [
        AffectedPageResult(
            page_url=page,
            broken_count=affected_counts[page],
            status_codes=sorted(affected_map[page]),
        )
        for page in sorted(affected_counts.keys(), key=lambda p: (-affected_counts[p], p))
    ]
    summary.affected_pages_count = len(affected_pages)

    duration_ms = int((time.perf_counter() - started) * 1000)

    return BrokenLinkScanResult(
        url=start_url,
        pages_crawled=len(visited_pages),
        total_links_checked=len(page_statuses),
        broken_links_count=len(broken_links),
        summary=summary,
        affected_pages=affected_pages,
        broken_links=broken_links,
        scanned_at=datetime.now(timezone.utc).isoformat(),
        duration_ms=duration_ms,
    )
