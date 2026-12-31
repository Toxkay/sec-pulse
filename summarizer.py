from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field

import httpx

from fetcher import FeedItem, fetch_youtube_transcript
from storage import extract_cves

logger = logging.getLogger("sec-pulse.summarizer")


@dataclass
class AnalysisResult:
    should_notify: bool
    score: int
    topic: str
    summary: str
    why_it_matters: str
    cves: list[str] = field(default_factory=list)
    affected: str = ""
    mitre: list[str] = field(default_factory=list)


class Summarizer:
    def __init__(
        self,
        api_key: str,
        model: str,
        interests: list[str],
        language: str = "en",
        min_score: int = 6,
        groq_api_key: str = "",
        groq_model: str = "openai/gpt-oss-120b",
    ) -> None:
        self.api_key = api_key
        self.model = model
        self.groq_api_key = groq_api_key
        self.groq_model = groq_model
        self.interests = interests
        self.language = language
        self.min_score = min_score
        self._client = None

        if self.api_key and not self.groq_api_key:
            from google import genai

            self._client = genai.Client(api_key=self.api_key)

    def analyze(self, item: FeedItem) -> AnalysisResult:
        content = item.content
        if item.category == "video" and item.url:
            transcript = fetch_youtube_transcript(item.url)
            if transcript:
                content = f"Description: {content}\n\nTranscript excerpt: {transcript}"

        if self.groq_api_key:
            try:
                return self._groq_analyze(item, content)
            except Exception as exc:
                logger.warning("Groq analysis failed for '%s': %s. Using fallback.", item.title, exc)
                return self._keyword_fallback(item, content)

        if self._client is None:
            return self._keyword_fallback(item, content)

        try:
            return self._gemini_analyze(item, content)
        except Exception as exc:
            logger.warning("Gemini analysis failed for '%s': %s. Using fallback.", item.title, exc)
            return self._keyword_fallback(item, content)

    def _build_prompt(self, item: FeedItem, content: str) -> str:
        lang_instruction = (
            "Write `summary` and `why_it_matters` in clear, concise Egyptian/Modern Standard Arabic, "
            "keeping technical cybersecurity terms (e.g., RCE, CVE, APT, Red Team, OSINT, Cloud) in English."
            if self.language == "ar"
            else "Write `summary` and `why_it_matters` in crisp, technical English."
        )

        return f"""You are a senior cybersecurity intelligence analyst filtering items for a specialist.
User's focus areas: {", ".join(self.interests)}

Item metadata:
- Category: {item.category}
- Source: {item.source_name}
- Title: {item.title}
- Content: {content[:3500]}

Task:
1. Rate relevance & importance from 1 to 10 based on the user's focus areas.
   - 9-10: Active zero-day/CVE exploitation, critical RCE/auth bypass, major APT/nation-state breach, or breakthrough red team technique.
   - 7-8: High-value security research, major data breach/ransomware, notable new offensive/OSINT tool, or curated podcast/briefing.
   - 5-6: Useful security news or routine tool update.
   - 1-4: Marketing fluff, generic press release, sponsored content, or unrelated.
2. Pick a SPECIFIC topic label from these cybersecurity domains (combine 2 with ` / ` if relevant, e.g. "Data Breach / Cloud Security" or "Red Teaming / Active Directory" — never use vague labels like "News" or "General"):
   - Red Teaming, Pentesting, Active Directory, OSINT, Cloud Security, CVE / Zero-Day, Exploit / PoC, Data Breach, Ransomware, APT / Nation-State, Malware / C2, Cryptography, AppSec / Web, Supply Chain, DFIR, AI Security, Network / Infra, National Security, Infosec Briefing, Security Tool.
3. {lang_instruction}
4. `summary`: Write EXACTLY 2 crisp, non-repetitive bullet points separated by `\\n`, each starting with `• ` (max 240 chars total):
   - Bullet 1: Core event + specific technical mechanism (e.g., auth bypass, RCE, CVSS, tool/technique).
   - Bullet 2: Real-world impact, threat actor, or exploitation scope.
   Do NOT write generic filler like "organizations should patch immediately" or "this highlights the importance of security".
5. `why_it_matters`: 1 sharp, specific takeaway for a red teamer / security engineer (max 120 chars, no generic advice).
6. Extract technical metadata if explicitly mentioned (otherwise return empty list / empty string):
   - `cves`: list of CVE IDs (e.g. ["CVE-2026-12345"])
   - `affected`: concise affected products (e.g. "Trellix HX, VMware vCenter, PaperCut") or ""
   - `mitre`: up to 3 short MITRE ATT&CK technique IDs ONLY (e.g. ["T1190", "T1068"]) or []

Return ONLY valid JSON with keys:
{{"score": int, "topic": str, "summary": str, "why_it_matters": str, "cves": [str], "affected": str, "mitre": [str]}}
"""

    def _parse_ai_json(self, raw_text: str, item: FeedItem, content: str) -> AnalysisResult:
        data = json.loads(raw_text)
        score = max(1, min(10, int(data.get("score", 5))))
        should_notify = item.always_notify or (score >= self.min_score)

        # Merge AI-extracted CVEs with regex-detected CVEs so none are missed
        ai_cves = [str(c).upper().strip() for c in (data.get("cves") or []) if str(c).strip()]
        regex_cves = extract_cves(f"{item.title} {content[:1200]}")
        cves = sorted(set(ai_cves + regex_cves))[:6]

        mitre_raw = data.get("mitre") or []
        mitre = [str(m).strip()[:60] for m in mitre_raw if str(m).strip()][:3]

        return AnalysisResult(
            should_notify=should_notify,
            score=score,
            topic=str(data.get("topic") or item.category.upper())[:60],
            summary=str(data.get("summary") or content[:300])[:900],
            why_it_matters=str(data.get("why_it_matters") or "")[:300],
            cves=cves,
            affected=str(data.get("affected") or "")[:180],
            mitre=mitre,
        )

    def _call_groq_json(self, prompt: str) -> str:
        fallback_models = [self.groq_model, "openai/gpt-oss-20b", "qwen/qwen3.8-27b"]
        models_to_try = list(dict.fromkeys(m for m in fallback_models if m))

        last_err: Exception | None = None
        for model_name in models_to_try:
            for attempt in range(3):
                resp = httpx.post(
                    "https://api.groq.com/openai/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {self.groq_api_key}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": model_name,
                        "messages": [{"role": "user", "content": prompt}],
                        "response_format": {"type": "json_object"},
                        "temperature": 0.2,
                    },
                    timeout=35.0,
                )
                if resp.status_code == 429:
                    retry_after = float(resp.headers.get("retry-after", 4.0 * (attempt + 1)))
                    if retry_after > 30.0:
                        logger.info(
                            "Groq daily limit hit on %s (retry-after %.0fs); switching to fallback model...",
                            model_name,
                            retry_after,
                        )
                        last_err = RuntimeError(f"429 daily limit on {model_name}")
                        break
                    if attempt < 2:
                        logger.info("Groq RPM limit on %s; waiting %.1fs...", model_name, retry_after)
                        time.sleep(min(retry_after, 15.0))
                        continue
                if resp.status_code == 404:
                    last_err = RuntimeError(f"Model {model_name} not found")
                    break
                resp.raise_for_status()
                raw_text = resp.json()["choices"][0]["message"]["content"]
                time.sleep(1.0)
                return raw_text

        raise last_err or RuntimeError("Groq rate limit persisted across all fallback models")

    def _groq_analyze(self, item: FeedItem, content: str) -> AnalysisResult:
        raw_text = self._call_groq_json(self._build_prompt(item, content))
        return self._parse_ai_json(raw_text, item, content)

    def _gemini_analyze(self, item: FeedItem, content: str) -> AnalysisResult:
        from google.genai import types

        prompt = self._build_prompt(item, content)
        response = self._client.models.generate_content(
            model=self.model,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                temperature=0.2,
            ),
        )
        return self._parse_ai_json(response.text, item, content)

    def generate_weekly_digest(self, items: list[dict]) -> dict:
        """Synthesizes a Top-5/7 Weekly Executive Security Brief from recent notified items."""
        if not items:
            return {
                "headline": "Weekly Cyber Intel Digest",
                "executive_summary": "No high-priority security alerts were recorded this week.",
                "top_stories": [],
            }

        condensed = "\n".join(
            f"- [{it['score']}/10 | {it['topic']}] {it['title']} ({it['source_name']}) -> {it['url']}"
            for it in items[:30]
        )

        prompt = f"""You are a Chief Threat Intelligence Officer preparing a concise Weekly TL;DR Security Digest.

Items from the past 7 days:
{condensed}

Create a crisp executive weekly brief in English:
1. `headline`: Catchy, professional title for this week's security landscape (max 90 chars).
2. `executive_summary`: 2-3 sentences capturing the biggest themes of the week (max 350 chars).
3. `top_stories`: Pick the TOP 6 most impactful items across different domains (CVEs/Zero-days, Red Team/Pentest, Cloud, OSINT/NatSec, Tools/Briefings). Each item has:
   - `topic`: short domain label
   - `title`: concise title
   - `url`: exact URL from the list above
   - `takeaway`: 1 punchy sentence (max 140 chars)

Return ONLY valid JSON:
{{"headline": str, "executive_summary": str, "top_stories": [{{"topic": str, "title": str, "url": str, "takeaway": str}}]}}
"""
        if self.groq_api_key:
            raw = self._call_groq_json(prompt)
            return json.loads(raw)
        if self._client is not None:
            from google.genai import types

            resp = self._client.models.generate_content(
                model=self.model,
                contents=prompt,
                config=types.GenerateContentConfig(response_mime_type="application/json", temperature=0.2),
            )
            return json.loads(resp.text)

        return {
            "headline": "Weekly Cyber Intel Digest",
            "executive_summary": f"Top {min(6, len(items))} security items from the past 7 days.",
            "top_stories": [
                {"topic": it["topic"], "title": it["title"], "url": it["url"], "takeaway": it["summary"][:140]}
                for it in items[:6]
            ],
        }

    def _keyword_fallback(self, item: FeedItem, content: str) -> AnalysisResult:
        haystack = f"{item.title} {content} {' '.join(item.tags)}".lower()
        matched = [kw for kw in self.interests if kw.lower() in haystack]
        score = min(10, 5 + len(matched)) if matched else 4
        should_notify = item.always_notify or bool(matched)

        snippet = content[:350].strip()
        if len(content) > 350:
            snippet += "..."

        topic = matched[0].title() if matched else item.category.upper()
        cves = extract_cves(f"{item.title} {content[:1200]}")
        return AnalysisResult(
            should_notify=should_notify,
            score=score,
            topic=topic,
            summary=snippet or "New item published — click the title to view full details.",
            why_it_matters="",
            cves=cves,
        )
