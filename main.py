from __future__ import annotations

import argparse
import asyncio
import logging
import sys

import httpx

from config import Settings, load_settings
from fetcher import fetch_all_items
from notifier import send_discord_notification, send_weekly_digest
from notion_sync import save_to_notion
from storage import SeenStore
from summarizer import Summarizer

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logger = logging.getLogger("sec-pulse")


async def run_cycle(
    settings: Settings,
    store: SeenStore,
    summarizer: Summarizer,
    seed_only: bool = False,
    dry_run: bool = False,
    test_limit: int | None = None,
) -> int:
    logger.info("Fetching feeds...")
    items = await fetch_all_items(settings.sources, limit_per_feed=settings.max_items_per_feed)
    logger.info("Fetched %d items across all sources.", len(items))

    new_items = [item for item in items if not store.is_seen(item.item_key, item.title)]
    logger.info("Found %d new unseen items.", len(new_items))

    if seed_only:
        for item in new_items:
            store.mark_seen(item.item_key, item.title, item.source_name, item.category, item.content)
        logger.info("Seeded %d existing items into %s (no notifications sent).", len(new_items), settings.db_path)
        return 0

    sent_count = 0
    async with httpx.AsyncClient(timeout=httpx.Timeout(15.0)) as client:
        for item in new_items:
            if test_limit is not None and sent_count >= test_limit:
                break

            # Cross-source CVE & story deduplication
            dup_reason = store.is_duplicate_story(item.title, item.content, item.category)
            if dup_reason:
                logger.info("Deduplicated (%s): %s", dup_reason, item.title)
                if not dry_run:
                    store.mark_seen(item.item_key, item.title, item.source_name, item.category, item.content)
                continue

            analysis = await asyncio.to_thread(summarizer.analyze, item)

            if not analysis.should_notify:
                logger.info("Skipped (score %d/%d): %s", analysis.score, settings.min_relevance_score, item.title)
                if not dry_run:
                    store.mark_seen(item.item_key, item.title, item.source_name, item.category, item.content)
                continue

            if dry_run:
                logger.info(
                    "[DRY-RUN] Would notify [%s] (%d/10) %s | CVEs=%s | MITRE=%s",
                    item.category,
                    analysis.score,
                    item.title,
                    analysis.cves,
                    analysis.mitre,
                )
                sent_count += 1
                continue

            # Smart routing: send CVE / Zero-Day / Exploit news articles directly to #cves
            route_category = item.category
            topic_lower = analysis.topic.lower()
            if item.category == "news" and (
                analysis.cves
                or any(k in topic_lower for k in ("cve", "zero-day", "exploit"))
            ):
                route_category = "cve"

            webhook_url = settings.webhook_for(route_category)
            channel_id = settings.channel_for(route_category)
            ok = await send_discord_notification(
                client,
                webhook_url,
                item,
                analysis,
                ping_on_critical=settings.ping_on_critical,
                route_category=route_category,
                bot_token=settings.discord_bot_token,
                channel_id=channel_id,
            )
            if ok:
                store.mark_seen(item.item_key, item.title, item.source_name, item.category, item.content)
                store.record_notified(
                    item_key=item.item_key,
                    title=item.title,
                    url=item.url,
                    source_name=item.source_name,
                    category=item.category,
                    topic=analysis.topic,
                    score=analysis.score,
                    summary=analysis.summary,
                )
                sent_count += 1
                logger.info("Notified [%s] (%d/10): %s", item.category, analysis.score, item.title)

                # Optional: Auto-save high-value write-ups (8+/10) to Notion Knowledge Base
                if (
                    settings.notion_token
                    and settings.notion_database_id
                    and analysis.score >= settings.notion_min_score
                ):
                    await save_to_notion(
                        client,
                        settings.notion_token,
                        settings.notion_database_id,
                        item,
                        analysis,
                    )

                await asyncio.sleep(1.0)
            else:
                logger.warning("Failed to notify for: %s (will retry next cycle)", item.title)

    logger.info("Cycle complete. Sent %d notifications.", sent_count)
    return sent_count


async def run_digest(settings: Settings, store: SeenStore, summarizer: Summarizer, days: int = 7) -> None:
    items = store.recent_notified(days=days, limit=40)
    logger.info("Building weekly digest from %d notified items (last %d days)...", len(items), days)
    digest = await asyncio.to_thread(summarizer.generate_weekly_digest, items)
    async with httpx.AsyncClient(timeout=httpx.Timeout(15.0)) as client:
        webhook_url = settings.webhook_for("digest")
        channel_id = settings.channel_for("digest")
        ok = await send_weekly_digest(
            client,
            webhook_url,
            digest,
            total_items=len(items),
            bot_token=settings.discord_bot_token,
            channel_id=channel_id,
        )
        if ok:
            logger.info("Weekly digest sent to Discord!")
        else:
            logger.error("Failed to send weekly digest.")


async def main_async(args: argparse.Namespace) -> None:
    settings = load_settings()
    store = SeenStore(settings.db_path)
    interests = settings.sources.get("interests", [])
    summarizer = Summarizer(
        api_key=settings.gemini_api_key,
        model=settings.gemini_model,
        interests=interests,
        language=settings.summary_language,
        min_score=settings.min_relevance_score,
        groq_api_key=settings.groq_api_key,
        groq_model=settings.groq_model,
    )

    if not settings.groq_api_key and not settings.gemini_api_key:
        logger.warning("No AI API key set — running in keyword-filter mode (no AI summaries).")

    try:
        if args.digest:
            await run_digest(settings, store, summarizer, days=7)
            return

        if args.seed or (store.count() == 0 and not args.dry_run and not args.test and not args.no_seed):
            logger.info("First run detected — seeding existing items so you only get NEW alerts from now on.")
            await run_cycle(settings, store, summarizer, seed_only=True)
            if args.seed:
                return

        if args.test:
            logger.info("Running test mode (sending up to 2 sample notifications to Discord)...")
            await run_cycle(settings, store, summarizer, dry_run=args.dry_run, test_limit=2)
            return

        if args.once or args.dry_run:
            await run_cycle(settings, store, summarizer, dry_run=args.dry_run)
            return

        logger.info("Sec-Pulse started! Polling every %d minutes...", settings.poll_interval_minutes)
        while True:
            try:
                await run_cycle(settings, store, summarizer)
            except Exception as exc:
                logger.exception("Unexpected error in polling cycle: %s", exc)
            await asyncio.sleep(settings.poll_interval_minutes * 60)
    finally:
        store.close()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Sec-Pulse — Real-Time Cybersecurity Discord Notifier")
    parser.add_argument("--once", action="store_true", help="Run a single polling cycle and exit")
    parser.add_argument("--dry-run", action="store_true", help="Fetch and analyze without sending to Discord or saving")
    parser.add_argument("--seed", action="store_true", help="Mark all current items as seen without sending notifications")
    parser.add_argument("--no-seed", action="store_true", help="Disable automatic seeding on first run")
    parser.add_argument("--test", action="store_true", help="Send up to 2 sample notifications immediately to test Discord")
    parser.add_argument("--digest", action="store_true", help="Generate and send the Weekly TL;DR Intel Digest")
    return parser.parse_args()


if __name__ == "__main__":
    try:
        asyncio.run(main_async(parse_args()))
    except KeyboardInterrupt:
        logger.info("Sec-Pulse stopped by user.")
        sys.exit(0)
