from __future__ import annotations

import logging
from datetime import datetime, timezone

import httpx

from fetcher import FeedItem
from summarizer import AnalysisResult

logger = logging.getLogger("sec-pulse.notion")

NOTION_API_URL = "https://api.notion.com/v1/pages"
NOTION_VERSION = "2022-06-28"


async def save_to_notion(
    client: httpx.AsyncClient,
    token: str,
    database_id: str,
    item: FeedItem,
    analysis: AnalysisResult,
    route_category: str | None = None,
) -> bool:
    """Saves a Sec-Pulse intel item into the user's Notion 'Sec-Pulse Intel' database."""
    if not token or not database_id:
        return False

    headers = {
        "Authorization": f"Bearer {token}",
        "Notion-Version": NOTION_VERSION,
        "Content-Type": "application/json",
    }

    children = [
        {
            "object": "block",
            "type": "heading_3",
            "heading_3": {"rich_text": [{"type": "text", "text": {"content": "Summary"}}]},
        },
        {
            "object": "block",
            "type": "paragraph",
            "paragraph": {
                "rich_text": [{"type": "text", "text": {"content": analysis.summary[:1900]}}]
            },
        },
    ]
    if analysis.why_it_matters:
        children.append(
            {
                "object": "block",
                "type": "callout",
                "callout": {
                    "icon": {"emoji": "💡"},
                    "rich_text": [
                        {
                            "type": "text",
                            "text": {"content": f"Takeaway: {analysis.why_it_matters[:1800]}"},
                        }
                    ],
                },
            }
        )

    effective_cat = (route_category or item.category).upper()
    properties: dict = {
        "Topic": {"title": [{"text": {"content": item.title[:200]}}]},
        "Source": {"select": {"name": item.source_name.replace(",", " ")[:90]}},
        "Category": {"select": {"name": effective_cat}},
        "Score": {"number": analysis.score},
        "Date": {"date": {"start": datetime.now(timezone.utc).strftime("%Y-%m-%d")}},
        "Action": {"status": {"name": "Captured"}},
    }
    if item.url:
        properties["Link"] = {"url": item.url}
    if analysis.why_it_matters:
        properties["Takeaway"] = {
            "rich_text": [{"text": {"content": analysis.why_it_matters[:1800]}}]
        }
    if analysis.cves:
        properties["CVEs"] = {
            "rich_text": [{"text": {"content": ", ".join(analysis.cves[:8])}}]
        }
    if analysis.mitre:
        properties["MITRE ATT&CK"] = {
            "rich_text": [{"text": {"content": ", ".join(analysis.mitre[:4])}}]
        }

    payload = {
        "parent": {"database_id": database_id},
        "properties": properties,
        "children": children,
    }

    try:
        resp = await client.post(NOTION_API_URL, headers=headers, json=payload)
        if resp.status_code in (200, 201):
            logger.info("Saved to Notion: %s", item.title)
            return True
        logger.warning("Notion API returned %s: %s", resp.status_code, resp.text[:200])
        return False
    except Exception as exc:
        logger.warning("Notion sync failed for '%s': %s", item.title, exc)
        return False
