from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv


@dataclass
class Settings:
    discord_bot_token: str
    discord_channel_default: str
    discord_channel_news: str
    discord_channel_cves: str
    discord_channel_podcasts: str
    discord_channel_videos: str
    discord_channel_tools: str
    discord_channel_digest: str
    discord_webhook_default: str
    discord_webhook_news: str
    discord_webhook_cves: str
    discord_webhook_podcasts: str
    discord_webhook_videos: str
    discord_webhook_tools: str
    discord_webhook_digest: str
    groq_api_key: str
    groq_model: str
    gemini_api_key: str
    gemini_model: str
    summary_language: str
    min_relevance_score: int
    ping_on_critical: bool
    poll_interval_minutes: int
    db_path: Path
    max_items_per_feed: int
    notion_token: str
    notion_database_id: str
    notion_min_score: int
    sources: dict[str, Any] = field(default_factory=dict)

    def channel_for(self, category: str) -> str:
        mapping = {
            "news": self.discord_channel_news,
            "cve": self.discord_channel_cves,
            "podcast": self.discord_channel_podcasts,
            "video": self.discord_channel_videos,
            "tool": self.discord_channel_tools or self.discord_channel_news,
            "digest": self.discord_channel_digest or self.discord_channel_news,
        }
        return mapping.get(category) or self.discord_channel_default

    def webhook_for(self, category: str) -> str:
        mapping = {
            "news": self.discord_webhook_news,
            "cve": self.discord_webhook_cves,
            "podcast": self.discord_webhook_podcasts,
            "video": self.discord_webhook_videos,
            "tool": self.discord_webhook_tools or self.discord_webhook_news,
            "digest": self.discord_webhook_digest or self.discord_webhook_news,
        }
        return mapping.get(category) or self.discord_webhook_default


def load_settings(base_dir: Path | None = None) -> Settings:
    root = base_dir or Path(__file__).resolve().parent
    load_dotenv(root / ".env", override=True)

    sources_path = root / "sources.yaml"
    with sources_path.open("r", encoding="utf-8") as f:
        sources = yaml.safe_load(f) or {}

    db_rel = os.getenv("DB_PATH", "data/seen_items.db")
    db_path = Path(db_rel) if Path(db_rel).is_absolute() else root / db_rel

    return Settings(
        discord_bot_token=os.getenv("DISCORD_BOT_TOKEN", "").strip(),
        discord_channel_default=os.getenv("DISCORD_CHANNEL_DEFAULT", "").strip(),
        discord_channel_news=os.getenv("DISCORD_CHANNEL_NEWS", "").strip(),
        discord_channel_cves=os.getenv("DISCORD_CHANNEL_CVES", "").strip(),
        discord_channel_podcasts=os.getenv("DISCORD_CHANNEL_PODCASTS", "").strip(),
        discord_channel_videos=os.getenv("DISCORD_CHANNEL_VIDEOS", "").strip(),
        discord_channel_tools=os.getenv("DISCORD_CHANNEL_TOOLS", "").strip(),
        discord_channel_digest=os.getenv("DISCORD_CHANNEL_DIGEST", "").strip(),
        discord_webhook_default=os.getenv("DISCORD_WEBHOOK_DEFAULT", "").strip(),
        discord_webhook_news=os.getenv("DISCORD_WEBHOOK_NEWS", "").strip(),
        discord_webhook_cves=os.getenv("DISCORD_WEBHOOK_CVES", "").strip(),
        discord_webhook_podcasts=os.getenv("DISCORD_WEBHOOK_PODCASTS", "").strip(),
        discord_webhook_videos=os.getenv("DISCORD_WEBHOOK_VIDEOS", "").strip(),
        discord_webhook_tools=os.getenv("DISCORD_WEBHOOK_TOOLS", "").strip(),
        discord_webhook_digest=os.getenv("DISCORD_WEBHOOK_DIGEST", "").strip(),
        groq_api_key=os.getenv("GROQ_API_KEY", "").strip(),
        groq_model=os.getenv("GROQ_MODEL", "openai/gpt-oss-120b").strip(),
        gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
        gemini_model=os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip(),
        summary_language=os.getenv("SUMMARY_LANGUAGE", "en").strip().lower(),
        min_relevance_score=int(os.getenv("MIN_RELEVANCE_SCORE", "6")),
        ping_on_critical=os.getenv("PING_ON_CRITICAL", "true").strip().lower() in ("1", "true", "yes"),
        poll_interval_minutes=int(os.getenv("POLL_INTERVAL_MINUTES", "10")),
        db_path=db_path,
        max_items_per_feed=int(os.getenv("MAX_ITEMS_PER_FEED", "3")),
        notion_token=os.getenv("NOTION_TOKEN", "").strip(),
        notion_database_id=os.getenv("NOTION_DATABASE_ID", "").strip(),
        notion_min_score=int(os.getenv("NOTION_MIN_SCORE", "8")),
        sources=sources,
    )
