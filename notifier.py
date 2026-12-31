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
    "tool": {"color": 0xF39C12, "emoji": "🛠️", "bot_name": "Sec-Pulse • Tools"},
}


def _priority_badge(score: int) -> str:
    if score >= 9:
        return f"🚨 {score}/10 Critical"
    if score >= 8:
        return f"🔴 {score}/10 High"
    if score >= 6:
        return f"🟡 {score}/10"
    return f"🟢 {score}/10"


def build_discord_payload(
    item: FeedItem,
    analysis: AnalysisResult,
    ping_on_critical: bool = True,
    route_category: str | None = None,
) -> dict:
    effective_cat = route_category or item.category
    style = CATEGORY_STYLE.get(
        effective_cat, {"color": 0x95A5A6, "emoji": "🔔", "bot_name": "Sec-Pulse"}
    )
    is_critical = analysis.score >= 9
    color = 0xE74C3C if is_critical else style["color"]
    title = item.title[:256]

    # Clean top bar: Source • Topic • Priority
    author_line = f"{item.source_name}  •  {analysis.topic}  •  {_priority_badge(analysis.score)}"[:256]

    # Clean body: 2 tight bullets + optional compact intel strip + crisp takeaway
    sections: list[str] = []
    if analysis.summary:
        formatted_summary = analysis.summary.strip().replace(" • ", "\n• ")
        sections.append(formatted_summary)

    intel_lines: list[str] = []
    if analysis.affected:
        intel_lines.append(f"🎯 **Affected:** {analysis.affected[:140]}")
    if analysis.cves:
        cve_links = " • ".join(
            f"[{c}](https://nvd.nist.gov/vuln/detail/{c})" for c in analysis.cves[:5]
        )
        intel_lines.append(f"🛡️ **CVEs:** {cve_links}")
    if analysis.mitre:
        # Keep MITRE IDs compact so they stay on one sleek line
        short_mitre = [m.split(" - ")[0].strip() for m in analysis.mitre[:4]]
        intel_lines.append("⚔️ **MITRE:** " + " ".join(f"`{m}`" for m in short_mitre))

    if intel_lines:
        sections.append("\n".join(intel_lines))

    if analysis.why_it_matters:
        sections.append(f"> 💡 **Takeaway:** {analysis.why_it_matters.strip()}")

    description = "\n\n".join(sections)[:3800]

    embed = {
        "author": {"name": author_line},
        "title": title,
        "url": item.url or None,
        "description": description,
        "color": color,
        "footer": {"text": f"Sec-Pulse • {effective_cat.upper()}"},
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    payload: dict = {
        "username": style["bot_name"],
        "embeds": [embed],
    }
    if is_critical and ping_on_critical:
        payload["content"] = "🚨 @here"

    return payload


def _action_buttons() -> list[dict]:
    return [
        {
            "type": 1,  # Action Row
            "components": [
                {
                    "type": 2,  # Button
                    "style": 2,  # Secondary (Gray)
                    "label": "✅ Mark Read",
                    "custom_id": "secpulse:read",
                },
                {
                    "type": 2,  # Button
                    "style": 1,  # Primary (Blurple)
                    "label": "🔖 Save to Notion",
                    "custom_id": "secpulse:notion",
                },
            ],
        }
    ]


def build_digest_payload(digest: dict, total_items: int) -> dict:
    headline = str(digest.get("headline") or "Weekly Cyber Intel Digest")[:240]
    exec_summary = str(digest.get("executive_summary") or "")[:1000]
    stories = digest.get("top_stories") or []

    fields: list[dict] = []
    for idx, st in enumerate(stories[:7], start=1):
        topic = str(st.get("topic") or "Intel")[:50]
        title = str(st.get("title") or "Untitled")[:180]
        url = str(st.get("url") or "").strip()
        takeaway = str(st.get("takeaway") or "")[:250]
        link_line = f"[{title}]({url})" if url else f"**{title}**"
        fields.append(
            {
                "name": f"{idx}. `{topic}`",
                "value": f"{link_line}\n{takeaway}"[:1024],
                "inline": False,
            }
        )

    embed = {
        "author": {"name": f"Sec-Pulse Weekly Brief • {total_items} alerts analyzed"},
        "title": f"📊 {headline}",
        "description": exec_summary,
        "color": 0xF1C40F,  # Gold
        "fields": fields,
        "footer": {"text": "Sec-Pulse • WEEKLY DIGEST"},
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    return {
        "username": "Sec-Pulse • Weekly Brief",
        "embeds": [embed],
    }


async def _post_webhook(client: httpx.AsyncClient, webhook_url: str, payload: dict, label: str) -> bool:
    if not webhook_url or "YOUR_WEBHOOK_ID" in webhook_url:
        logger.error("Discord webhook URL is not configured for '%s'.", label)
        return False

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
                label,
                resp.text[:200],
            )
            return False
        except Exception as exc:
            logger.warning("Discord send error (attempt %d): %s", attempt + 1, exc)
            await asyncio.sleep(1.5)

    return False


async def _post_bot_message(
    client: httpx.AsyncClient,
    bot_token: str,
    channel_id: str,
    payload: dict,
    label: str,
    with_buttons: bool = True,
) -> bool:
    url = f"https://discord.com/api/v10/channels/{channel_id}/messages"
    headers = {
        "Authorization": f"Bot {bot_token}",
        "Content-Type": "application/json",
    }
    bot_payload = {k: v for k, v in payload.items() if k != "username"}
    if with_buttons:
        bot_payload["components"] = _action_buttons()

    for attempt in range(3):
        try:
            resp = await client.post(url, headers=headers, json=bot_payload)
            if resp.status_code in (200, 201):
                return True
            if resp.status_code == 429:
                retry_after = float(resp.json().get("retry_after", 2.0))
                logger.info("Discord Bot rate limited; sleeping %.2fs", retry_after)
                await asyncio.sleep(retry_after + 0.5)
                continue
            logger.warning(
                "Discord Bot API returned %s for '%s': %s",
                resp.status_code,
                label,
                resp.text[:200],
            )
            return False
        except Exception as exc:
            logger.warning("Discord Bot send error (attempt %d): %s", attempt + 1, exc)
            await asyncio.sleep(1.5)
    return False


async def send_discord_notification(
    client: httpx.AsyncClient,
    webhook_url: str,
    item: FeedItem,
    analysis: AnalysisResult,
    ping_on_critical: bool = True,
    route_category: str | None = None,
    bot_token: str = "",
    channel_id: str = "",
) -> bool:
    payload = build_discord_payload(
        item,
        analysis,
        ping_on_critical=ping_on_critical,
        route_category=route_category,
    )
    if bot_token and channel_id:
        return await _post_bot_message(client, bot_token, channel_id, payload, item.title, with_buttons=True)
    return await _post_webhook(client, webhook_url, payload, item.title)


async def send_weekly_digest(
    client: httpx.AsyncClient,
    webhook_url: str,
    digest: dict,
    total_items: int,
    bot_token: str = "",
    channel_id: str = "",
) -> bool:
    payload = build_digest_payload(digest, total_items)
    if bot_token and channel_id:
        return await _post_bot_message(client, bot_token, channel_id, payload, "weekly-digest", with_buttons=False)
    return await _post_webhook(client, webhook_url, payload, "weekly-digest")
