from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

import httpx

from fetcher import FeedItem
from summarizer import AnalysisResult

logger = logging.getLogger("sec-pulse.notifier")

CATEGORY_STYLE = {
    "cve": {"color": 0xE74C3C, "emoji": "🚨", "bot_name": "Sec-Pulse • CVEs"},
    "news": {"color": 0x3498DB, "emoji": "📰", "bot_name": "Sec-Pulse • Intel"},
    "podcast": {"color": 0x2ECC71, "emoji": "🎙️", "bot_name": "Sec-Pulse • Podcasts"},
    "video": {"color": 0x9B59B6, "emoji": "🎥", "bot_name": "Sec-Pulse • YouTube"},
}


def _priority_badge(score: int) -> str:
    if score >= 8:
        return f"🔴 {score}/10 (High)"
    if score >= 6:
        return f"🟡 {score}/10 (Medium)"
    return f"🟢 {score}/10 (Info)"


def build_discord_payload(item: FeedItem, analysis: AnalysisResult) -> dict:
    style = CATEGORY_STYLE.get(
        item.category, {"color": 0x95A5A6, "emoji": "🔔", "bot_name": "Sec-Pulse"}
    )
    title = f"{style['emoji']} {item.title}"[:256]

    parts: list[str] = []
    if analysis.summary:
        # Ensure each bullet starts on a fresh line for clean RTL reading
        formatted_summary = analysis.summary.strip().replace(" • ", "\n• ")
        parts.append(formatted_summary)
    if analysis.why_it_matters:
        parts.append(f"\n> 💡 **Why it matters:** {analysis.why_it_matters.strip()}")
    description = "\n".join(parts)[:3800]

    fields = [
        {"name": "🏷️ Topic", "value": f"`{analysis.topic[:100]}`", "inline": True},
        {"name": "⚡ Priority", "value": _priority_badge(analysis.score), "inline": True},
    ]

    embed = {
        "author": {"name": item.source_name[:256]},
        "title": title,
        "url": item.url or None,
        "description": description,
        "color": style["color"],
        "fields": fields,
        "footer": {"text": f"Sec-Pulse • {item.category.upper()}"},
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    return {
        "username": style["bot_name"],
        "embeds": [embed],
    }


async def send_discord_notification(
    client: httpx.AsyncClient,
    webhook_url: str,
    item: FeedItem,
    analysis: AnalysisResult,
) -> bool:
    if not webhook_url or "YOUR_WEBHOOK_ID" in webhook_url:
        logger.error("Discord webhook URL is not configured for category '%s'.", item.category)
        return False

    payload = build_discord_payload(item, analysis)

    for attempt in range(3):
        try:
            resp = await client.post(webhook_url, json=payload)
            if resp.status_code in (200, 204):
                return True
            if resp.status_code == 429:
                retry_after = float(resp.json().get("retry_after", 2.0))
                logger.info("Discord rate limited; sleeping %.2fs", retry_after)
                await asyncio.sleep(retry_after + 0.5)
                continue
            logger.warning(
                "Discord webhook returned %s for '%s': %s",
                resp.status_code,
                item.title,
                resp.text[:200],
            )
            return False
        except Exception as exc:
            logger.warning("Discord send error (attempt %d): %s", attempt + 1, exc)
            await asyncio.sleep(1.5)

    return False
