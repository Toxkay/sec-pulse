from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass

import httpx

from fetcher import FeedItem, fetch_youtube_transcript

logger = logging.getLogger("sec-pulse.summarizer")


@dataclass
class AnalysisResult:
    should_notify: bool
    score: int
    topic: str
    summary: str
    why_it_matters: str


class Summarizer:
    def __init__(
        self,
        api_key: str,
        model: str,
        interests: list[str],
        language: str = "ar",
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
            else "Write `summary` and `why_it_matters` in clear, concise English."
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
   - 8-10: Active zero-day/CVE exploitation, major APT/national security incident, high-value red team/pentest/OSINT/cloud research, or curated podcast/video episode.
   - 5-7: Useful security news or tool release.
   - 1-4: Marketing fluff, generic press release, sponsored content, or unrelated.
2. Pick a SPECIFIC topic label from these cybersecurity domains (combine 2 with ` / ` if relevant, e.g. "Data Breach / Cloud Security" or "Red Teaming / Active Directory" — never use vague labels like "News" or "General"):
   - Red Teaming, Pentesting, Active Directory, OSINT, Cloud Security, CVE / Zero-Day, Exploit / PoC, Data Breach, Ransomware, APT / Nation-State, Malware / C2, Cryptography, AppSec / Web, Supply Chain, DFIR, AI Security, Network / Infra, National Security, Infosec Briefing.
3. {lang_instruction}
4. `summary`: 3 clear, informative bullet points separated by newlines (`\n`), each starting with `• ` (around 350-550 chars total) covering what happened, technical details (CVE/technique/tool if any), and scope/impact.
5. `why_it_matters`: 1 sharp sentence explaining practical takeaway for a red teamer / security practitioner (max 180 chars).

Return ONLY valid JSON with keys:
{{"score": int, "topic": str, "summary": str, "why_it_matters": str}}
"""

    def _parse_ai_json(self, raw_text: str, item: FeedItem, content: str) -> AnalysisResult:
        data = json.loads(raw_text)
        score = max(1, min(10, int(data.get("score", 5))))
        should_notify = item.always_notify or (score >= self.min_score)

        return AnalysisResult(
            should_notify=should_notify,
            score=score,
            topic=str(data.get("topic") or item.category.upper())[:60],
            summary=str(data.get("summary") or content[:300])[:900],
            why_it_matters=str(data.get("why_it_matters") or "")[:300],
        )

    def _groq_analyze(self, item: FeedItem, content: str) -> AnalysisResult:
        prompt = self._build_prompt(item, content)
        for attempt in range(4):
            resp = httpx.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {self.groq_api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": self.groq_model,
                    "messages": [{"role": "user", "content": prompt}],
                    "response_format": {"type": "json_object"},
                    "temperature": 0.2,
                },
                timeout=30.0,
            )
            if resp.status_code == 429 and attempt < 3:
                retry_after = float(resp.headers.get("retry-after", 4.0 * (attempt + 1)))
                logger.info("Groq rate limited; waiting %.1fs before retry...", retry_after)
                time.sleep(min(retry_after, 20.0))
                continue
            resp.raise_for_status()
            raw_text = resp.json()["choices"][0]["message"]["content"]
            time.sleep(1.0)
            return self._parse_ai_json(raw_text, item, content)
        raise RuntimeError("Groq rate limit persisted after retries")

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

    def _keyword_fallback(self, item: FeedItem, content: str) -> AnalysisResult:
        haystack = f"{item.title} {content} {' '.join(item.tags)}".lower()
        matched = [kw for kw in self.interests if kw.lower() in haystack]
        score = min(10, 5 + len(matched)) if matched else 4
        should_notify = item.always_notify or bool(matched)

        snippet = content[:350].strip()
        if len(content) > 350:
            snippet += "..."

        topic = matched[0].title() if matched else item.category.upper()
        return AnalysisResult(
            should_notify=should_notify,
            score=score,
            topic=topic,
            summary=snippet or "New item published — click the title to view full details.",
            why_it_matters="",
        )
