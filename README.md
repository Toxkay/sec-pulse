# Sec-Pulse 🛡️🔔

Real-time personal **Cyber Threat Intelligence (CTI)** aggregator that monitors **security blogs, actively exploited CVEs (CISA KEV), podcasts, YouTube channels, and GitHub security tools**, summarizes & scores them with AI (**Groq / Gemini**), and delivers interactive alert cards to **Discord** with one-click **`✅ Mark Read`** and **`🔖 Save to Notion`** buttons.

Tailored for: **Red Teaming, Pentesting, Active Directory, OSINT, Cloud Security, CVEs / Zero-Days, Cryptography, Data Breaches, Ransomware, and National Security**.

---

## ✨ Features

- **Exact 5-Minute 24/7 Monitoring (100% Free):** Runs on GitHub Actions triggered every 5 minutes on the dot via `cron-job.org` — zero laptop resources, zero credit card.
- **48 Verified Sources (`sources.yaml`):**
  - **24 Security & Threat Intel Blogs:** The Hacker News, The Record, Bellingcat, SpecterOps, TrustedSec, Wiz, Mandiant / Google Cloud Threat Intel, Unit 42, XPN InfoSec, SensePost, hackndo, S3cur3Th1sSh1t, Krebs on Security, Microsoft Security, 404 Media, Google Project Zero, PortSwigger Research, The DFIR Report, Black Hills InfoSec, Datadog Security Labs, Permiso Security, Citizen Lab, Exploit-DB, and more.
  - **Actively Exploited CVEs:** CISA KEV JSON feed.
  - **9 Podcasts:** SANS Stormcast, Risky Business, Darknet Diaries, CyberWire Daily, Malicious Life, Masked Actors: BelArabi (Group-IB), Security Now, Stage Talks with Bellingcat, DAY[0].
  - **14 YouTube Channels (with transcript extraction):** IppSec, John Hammond, LiveOverflow, Bellingcat, NahamSec, Black Hills InfoSec, 13Cubed, Group-IB, Mandiant, SANS Institute, TrustedSec, Huntress, DEF CON, Black Hat.
  - **GitHub Security Radar:** Monitors newly active `red-team`, `osint`, `pentesting`, and `CVE-2026` repositories (`>= 25 stars`).
- **AI Filtering, Scoring & Technical Extraction:** Uses Groq (`openai/gpt-oss-120b`, with automatic `429` retry + Gemini fallback) to assign a `1–10` relevance score, specific domain topic, 2 crisp non-repetitive bullets, a practitioner takeaway, affected products, clickable NVD CVE links, and compact MITRE ATT&CK IDs.
- **Smart Channel Routing:** Automatically routes CVE / Zero-Day / Exploit news articles to `#cves`, GitHub tools/PoCs to `#tools`, podcasts to `#podcasts`, videos to `#youtube`, and general intel to `#news`.
- **CVE & Story Deduplication:** Tracks seen `CVE-YYYY-XXXXX` IDs (48h) and fuzzy headline similarity (36h) in SQLite (`data/seen_items.db`) so breaking stories aren't repeated across multiple sites.
- **Critical Alert Mode (`9–10/10`):** Highlights critical drops with a red accent border and `@here` ping.
- **Interactive Discord Buttons (via Cloudflare Worker):**
  - **`✅ Mark Read`** — dims and collapses the card to `✅ [READ]` and clears any `@here` ping.
  - **`🔖 Save to Notion`** — saves the full intel card (Topic, Source, Category, Score, CVEs, MITRE ATT&CK, Link, Summary, Takeaway) directly into a Notion Knowledge Base database.
- **Weekly TL;DR Intel Digest:** Synthesizes the week's Top 6 stories every Sunday into a single executive brief embed.

---

## 📁 Project Structure

```text
sec-pulse/
├── main.py                              # Entry point, polling loop, smart routing, --digest
├── config.py                            # Loads .env & sources.yaml
├── sources.yaml                         # All RSS, CISA KEV, Podcast, YouTube & GitHub Radar sources
├── fetcher.py                           # Async feed fetcher, YouTube transcripts, GitHub Search API
├── summarizer.py                        # Groq / Gemini AI analyzer, MITRE/CVE extraction & weekly digest
├── storage.py                           # SQLite seen store, CVE/story deduplication, digest history
├── notifier.py                          # Discord Bot API (with buttons) & Webhook fallback
├── notion_sync.py                       # Optional direct Notion API sync
├── worker/
│   └── worker.js                        # Zero-dependency Cloudflare Worker for Discord button clicks
├── .github/workflows/
│   ├── sec-pulse.yml                    # Main 5-minute check workflow (triggered via workflow_dispatch)
│   └── weekly-digest.yml                # Sunday Weekly TL;DR Digest workflow
├── Dockerfile                           # Optional container deployment
├── requirements.txt
└── .env.example
```

---

## 🚀 Deployment Architecture (Free 24/7)

1. **GitHub Actions (`.github/workflows/sec-pulse.yml`):** Runs `python main.py --once`, caches `data/seen_items.db` between runs, and posts cards via the Discord Bot API.
2. **`cron-job.org`:** Sends a `POST` request to GitHub's `workflow_dispatch` endpoint every 5 minutes using a least-privilege Fine-Grained PAT (`Actions: Read and write` scoped only to this repo).
3. **Cloudflare Worker (`worker/worker.js`):** Verifies Discord's `Ed25519` signature on button clicks and handles `✅ Mark Read` + `🔖 Save to Notion` with zero cold starts.

### Required GitHub Actions Secrets
| Secret | Purpose |
|---|---|
| `GROQ_API_KEY` | Free API key from [console.groq.com/keys](https://console.groq.com/keys) |
| `DISCORD_BOT_TOKEN` | Bot token from Discord Developer Portal |
| `DISCORD_CHANNEL_NEWS` | Channel ID for `#news` |
| `DISCORD_CHANNEL_CVES` | Channel ID for `#cves` |
| `DISCORD_CHANNEL_PODCASTS` | Channel ID for `#podcasts` |
| `DISCORD_CHANNEL_VIDEOS` | Channel ID for `#youtube` |
| `DISCORD_CHANNEL_TOOLS` | Channel ID for `#tools` |
| `DISCORD_WEBHOOK_*` | *(Optional fallback if not using Bot Token)* |
| `DISCORD_WEBHOOK_DIGEST` | *(Optional separate channel for Weekly Digest)* |

### Required Cloudflare Worker Secrets
| Secret | Purpose |
|---|---|
| `DISCORD_PUBLIC_KEY` | Public Key from Discord Developer Portal → General Information |
| `NOTION_TOKEN` | Internal Integration Secret from [notion.so/profile/integrations](https://www.notion.so/profile/integrations) |
| `NOTION_DATABASE_ID` | Target Notion database ID (connected to the integration) |

---

## 💻 Local Usage & CLI Flags

```powershell
pip install -r requirements.txt
copy .env.example .env
# Fill in your keys/channels in .env

python main.py --test     # Send up to 2 sample notifications to verify setup
python main.py --dry-run  # Fetch & analyze in terminal without sending to Discord
python main.py --seed     # Mark current items as seen without sending alerts
python main.py --once     # Run a single polling cycle and exit
python main.py --digest   # Generate and send the Weekly TL;DR Intel Digest
python main.py            # Run continuous local polling loop
```
