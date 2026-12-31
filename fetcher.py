from __future__ import annotations

import asyncio
import html
import logging
import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import feedparser
import httpx

logger = logging.getLogger("sec-pulse.fetcher")

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
HTML_TAG_RE = re.compile(r"<[^>]+>")


@dataclass
class FeedItem:
    item_key: str
    title: str
    url: str
    source_name: str
    category: str  # "news" | "cve" | "podcast" | "video"
    content: str
    published: str = ""
    tags: list[str] = field(default_factory=list)
    always_notify: bool = False
    extra: dict[str, Any] = field(default_factory=dict)


def clean_html(raw: str, max_chars: int = 3000) -> str:
    if not raw:
        return ""
    text = html.unescape(raw)
    text = HTML_TAG_RE.sub(" ", text)
    text = html.unescape(text)
    text = " ".join(text.split())
    return text[:max_chars]


def _extract_youtube_id(url: str) -> str | None:
    match = re.search(r"(?:v=|youtu\.be/|shorts/)([A-Za-z0-9_-]{11})", url)
    return match.group(1) if match else None


def fetch_youtube_transcript(video_url: str, max_chars: int = 4000) -> str:
    video_id = _extract_youtube_id(video_url)
    if not video_id:
        return ""
    try:
        from youtube_transcript_api import YouTubeTranscriptApi

        api = YouTubeTranscriptApi()
        if hasattr(api, "fetch"):
            transcript = api.fetch(video_id, languages=["en", "ar"])
            text = " ".join(snippet.text for snippet in transcript)
        else:
            transcript = YouTubeTranscriptApi.get_transcript(video_id, languages=["en", "ar"])
            text = " ".join(entry.get("text", "") for entry in transcript)
        return " ".join(text.split())[:max_chars]
    except Exception:
        return ""


async def _fetch_rss(
    client: httpx.AsyncClient,
    url: str,
    source_name: str,
    category: str,
    tags: list[str],
    always_notify: bool,
    limit: int,
) -> list[FeedItem]:
    resp = None
    max_attempts = 4 if category == "video" else 2
    for attempt in range(max_attempts):
        try:
            resp = await client.get(url, follow_redirects=True)
            if resp.status_code == 503 and attempt < max_attempts - 1:
                await asyncio.sleep(2.0 * (attempt + 1))
                continue
            resp.raise_for_status()
            break
        except Exception as exc:
            if attempt < max_attempts - 1:
                await asyncio.sleep(1.5 * (attempt + 1))
                continue
            logger.warning("Failed to fetch %s (%s): %s", source_name, url, exc)
            return []
    if resp is None:
        return []

    parsed = feedparser.parse(resp.text)
    items: list[FeedItem] = []

    for entry in parsed.entries[:limit]:
        link = entry.get("link", "").strip()
        title = clean_html(entry.get("title", "Untitled"), max_chars=240)
        entry_id = (entry.get("id") or entry.get("guid") or link or title).strip()
        published = entry.get("published") or entry.get("updated") or ""

        raw_body = ""
        if entry.get("content"):
            raw_body = entry.content[0].get("value", "")
        if not raw_body:
            raw_body = entry.get("summary") or entry.get("description") or ""
        content = clean_html(raw_body)

        items.append(
            FeedItem(
                item_key=f"{category}:{entry_id}",
                title=title,
                url=link,
                source_name=source_name,
                category=category,
                content=content,
                published=published,
                tags=list(tags),
                always_notify=always_notify,
            )
        )

    return items


async def _fetch_opml_feeds(
    client: httpx.AsyncClient,
    opml_url: str,
    max_feeds: int,
) -> list[dict[str, Any]]:
    try:
        resp = await client.get(opml_url, follow_redirects=True)
        resp.raise_for_status()
        root = ET.fromstring(resp.text)
    except Exception as exc:
        logger.warning("Failed to load OPML %s: %s", opml_url, exc)
        return []

    feeds: list[dict[str, Any]] = []
    for outline in root.iter("outline"):
        xml_url = outline.attrib.get("xmlUrl")
        if xml_url:
            feeds.append(
                {
                    "name": outline.attrib.get("title") or outline.attrib.get("text") or xml_url,
                    "url": xml_url,
                    "tags": ["opml", "news"],
                }
            )
            if len(feeds) >= max_feeds:
                break
    return feeds


async def _fetch_cisa_kev(client: httpx.AsyncClient, url: str, limit: int = 10) -> list[FeedItem]:
    try:
        resp = await client.get(url, follow_redirects=True)
        resp.raise_for_status()
        data = resp.json()
    except Exception as exc:
        logger.warning("Failed to fetch CISA KEV: %s", exc)
        return []

    vulns = data.get("vulnerabilities", [])
    vulns_sorted = sorted(vulns, key=lambda v: v.get("dateAdded", ""), reverse=True)[:limit]

    items: list[FeedItem] = []
    for v in vulns_sorted:
        cve_id = v.get("cveID", "UNKNOWN-CVE")
        vendor = v.get("vendorProject", "")
        product = v.get("product", "")
        title = f"[CISA KEV] {cve_id}: {vendor} {product} — {v.get('vulnerabilityName', '')}".strip()
        desc = (
            f"Description: {v.get('shortDescription', '')}\n"
            f"Required Action: {v.get('requiredAction', '')}\n"
            f"Known Ransomware Use: {v.get('knownRansomwareCampaignUse', 'Unknown')}\n"
            f"Due Date: {v.get('dueDate', 'N/A')}"
        )
        items.append(
            FeedItem(
                item_key=f"cve:{cve_id}",
                title=title[:240],
                url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                source_name="CISA KEV (Actively Exploited)",
                category="cve",
                content=desc,
                published=v.get("dateAdded", ""),
                tags=["cves", "actively-exploited", "national-security"],
                always_notify=True,
                extra={"cve_id": cve_id, "ransomware": v.get("knownRansomwareCampaignUse", "Unknown")},
            )
        )
    return items


async def _fetch_github_radar(
    client: httpx.AsyncClient,
    radar_cfg: dict[str, Any],
    limit: int = 5,
) -> list[FeedItem]:
    queries = radar_cfg.get("queries", []) or []
    min_stars = int(radar_cfg.get("min_stars", 20))
    lookback_days = int(radar_cfg.get("lookback_days", 14))
    since = (datetime.now(timezone.utc) - timedelta(days=lookback_days)).strftime("%Y-%m-%d")

    gh_headers = {"Accept": "application/vnd.github+json"}
    token = os.getenv("GITHUB_TOKEN", "").strip()
    if token:
        gh_headers["Authorization"] = f"Bearer {token}"

    items: list[FeedItem] = []
    seen_repos: set[str] = set()

    for q_entry in queries:
        q_term = q_entry.get("query", "").strip()
        if not q_term:
            continue
        full_q = f"{q_term} stars:>={min_stars} pushed:>={since}"
        try:
            resp = await client.get(
                "https://api.github.com/search/repositories",
                params={"q": full_q, "sort": "updated", "order": "desc", "per_page": limit},
                headers=gh_headers,
            )
            if resp.status_code == 403:
                logger.warning("GitHub Radar rate limited for query '%s'", q_term)
                break
            resp.raise_for_status()
            repos = resp.json().get("items", [])
        except Exception as exc:
            logger.warning("GitHub Radar failed for '%s': %s", q_term, exc)
            continue

        for repo in repos:
            full_name = repo.get("full_name", "")
            if not full_name or full_name in seen_repos:
                continue
            seen_repos.add(full_name)

            stars = repo.get("stargazers_count", 0)
            lang = repo.get("language") or "Unknown"
            topics = ", ".join(repo.get("topics", [])[:6])
            desc = repo.get("description") or "No description provided."
            content = (
                f"Repository: {full_name}\n"
                f"Stars: {stars} | Language: {lang}\n"
                f"Topics: {topics}\n"
                f"Description: {desc}"
            )
            items.append(
                FeedItem(
                    item_key=f"tool:gh:{full_name}",
                    title=f"[GitHub Tool] {full_name} (⭐ {stars})"[:240],
                    url=repo.get("html_url", ""),
                    source_name="GitHub Security Radar",
                    category="tool",
                    content=content,
                    published=repo.get("pushed_at", ""),
                    tags=list(q_entry.get("tags", ["tool", "github"])),
                    always_notify=False,
                    extra={"stars": stars, "language": lang},
                )
            )
        await asyncio.sleep(0.5)

    return items


async def fetch_all_items(sources: dict[str, Any], limit_per_feed: int = 5) -> list[FeedItem]:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, */*",
        "Accept-Language": "en-US,en;q=0.9",
    }
    timeout = httpx.Timeout(20.0, connect=10.0)

    async with httpx.AsyncClient(headers=headers, timeout=timeout) as client:
        tasks: list[asyncio.Future[Any] | Any] = []

        # 1. News feeds
        news_feeds = list(sources.get("news", []) or [])

        # Optional OPML sources
        for opml in sources.get("opml_sources", []) or []:
            if opml.get("enabled"):
                imported = await _fetch_opml_feeds(
                    client, opml["url"], int(opml.get("max_feeds", 25))
                )
                news_feeds.extend(imported)

        for src in news_feeds:
            tasks.append(
                _fetch_rss(
                    client=client,
                    url=src["url"],
                    source_name=src["name"],
                    category="news",
                    tags=src.get("tags", []),
                    always_notify=bool(src.get("always_notify", False)),
                    limit=limit_per_feed,
                )
            )

        # 2. CISA KEV CVEs
        cisa_cfg = sources.get("cisa_kev", {}) or {}
        if cisa_cfg.get("enabled"):
            tasks.append(_fetch_cisa_kev(client, cisa_cfg["url"], limit=max(limit_per_feed, 8)))

        # 3. Podcasts
        for pod in sources.get("podcasts", []) or []:
            tasks.append(
                _fetch_rss(
                    client=client,
                    url=pod["url"],
                    source_name=pod["name"],
                    category="podcast",
                    tags=pod.get("tags", []),
                    always_notify=bool(pod.get("always_notify", True)),
                    limit=limit_per_feed,
                )
            )

        # 4. YouTube Channels (staggered slightly to avoid YouTube 503 rate limits)
        async def _fetch_youtube_staggered(idx: int, yt: dict[str, Any]) -> list[FeedItem]:
            if idx > 0:
                await asyncio.sleep(idx * 0.8)
            yt_url = f"https://www.youtube.com/feeds/videos.xml?channel_id={yt['channel_id'].strip()}"
            return await _fetch_rss(
                client=client,
                url=yt_url,
                source_name=f"YouTube: {yt['name']}",
                category="video",
                tags=yt.get("tags", []),
                always_notify=bool(yt.get("always_notify", True)),
                limit=limit_per_feed,
            )

        for idx, yt in enumerate(sources.get("youtube", []) or []):
            if not yt.get("channel_id", "").strip():
                continue
            tasks.append(_fetch_youtube_staggered(idx, yt))

        # 5. GitHub Red Team Tool & CVE PoC Radar
        gh_cfg = sources.get("github_radar", {}) or {}
        if gh_cfg.get("enabled"):
            tasks.append(_fetch_github_radar(client, gh_cfg, limit=int(gh_cfg.get("max_per_query", 3))))

        results = await asyncio.gather(*tasks, return_exceptions=True)

    all_items: list[FeedItem] = []
    for res in results:
        if isinstance(res, list):
            all_items.extend(res)
        elif isinstance(res, Exception):
            logger.warning("Feed task error: %s", res)

    return all_items
