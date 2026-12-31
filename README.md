# Sec-Pulse

Sec-Pulse is a real-time cybersecurity notifier that collects security news, CVEs, podcasts, and YouTube videos, summarizes relevant items with AI, and sends Discord alerts.

## Features

- Monitors configured RSS feeds and YouTube channels
- Supports CISA KEV CVE feeds and OPML imports
- Scores and summarizes items with Groq or Gemini
- Sends notifications to a default Discord webhook or category-specific webhooks
- Prevents duplicate alerts by storing seen items locally
- Seeds existing items on the first run to avoid a notification flood

## Requirements

- Python 3.10+
- Discord webhook
- Optional Groq or Gemini API key

## Setup

1. Clone the repository:

```bash
git clone https://github.com/Toxkay/sec-pulse.git
cd sec-pulse
```

2. Create a virtual environment and install dependencies:

```bash
python -m venv .venv

# Linux/macOS
source .venv/bin/activate

# Windows PowerShell
.\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

3. Copy the environment template:

```bash
cp .env.example .env
```

4. Edit `.env`:

```env
DISCORD_WEBHOOK_DEFAULT=https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/YOUR_WEBHOOK_TOKEN
GROQ_API_KEY=YOUR_GROQ_API_KEY
GEMINI_API_KEY=YOUR_GEMINI_API_KEY
SUMMARY_LANGUAGE=en
POLL_INTERVAL_MINUTES=10
MIN_RELEVANCE_SCORE=6
```

Groq is recommended for fast summaries. Gemini is also supported. At least one AI key is optional; without one, Sec-Pulse uses keyword filtering and does not generate AI summaries.

You can also configure separate webhooks:

```env
DISCORD_WEBHOOK_NEWS=
DISCORD_WEBHOOK_CVES=
DISCORD_WEBHOOK_PODCASTS=
DISCORD_WEBHOOK_VIDEOS=
```

## Running

Test Discord delivery:

```bash
python main.py --test
```

Fetch and analyze items without sending notifications:

```bash
python main.py --dry-run
```

Run one polling cycle:

```bash
python main.py --once
```

Mark existing items as seen without sending notifications:

```bash
python main.py --seed
```

Run continuously:

```bash
python main.py
```

On the first run, Sec-Pulse automatically seeds existing items so only future alerts are sent. Use `--no-seed` to disable this protection.

## Docker

Build and run with Docker:

```bash
docker build -t sec-pulse .
docker run -d --restart unless-stopped --env-file .env -v "$(pwd)/data:/app/data" sec-pulse
```

## Configuration

- `POLL_INTERVAL_MINUTES`: polling interval
- `MIN_RELEVANCE_SCORE`: minimum AI score from 1–10
- `SUMMARY_LANGUAGE`: `en` or `ar`
- `DB_PATH`: local database path for seen items
- `MAX_ITEMS_PER_FEED`: maximum items fetched per source

News sources and interests are configured in `sources.yaml`.
