# Sec-Pulse 🛡️🔔

Real-time cybersecurity intelligence aggregator that monitors **News, CVEs (CISA KEV), Podcasts, and YouTube channels**, filters & summarizes them with **Gemini AI** (in Arabic or English), and pushes instant rich alerts to **Discord**.

Tailored for: **Red Teaming, OSINT, Pentesting, Cloud Security, CVEs, and National Security**.

---

## المميزات (Features)
- **مراقبة مستمرة (Near Real-Time):** بيشيّك كل 10 دقايق (أو 5 دقايق حسب رغبتك) وأول ما ينزل خبر/ثغرة/حلقة جديدة بيبعتلك إشعار فوراً.
- **فلترة وتلخيص بالـ AI:** بيستخدم Gemini (`gemini-2.5-flash` مجاني) عشان يدي لكل خبر تقييم أهمية من 10، ويلخصه في سطرين بالعربي مع المصطلحات التقنية بالإنجليزي + يوضح ليه مهم.
- **توجيه القنوات في Discord:** تقدري تبعتي كله في قناة واحدة، أو تقسّميهم لـ 4 قنوات (`#news`, `#cves`, `#podcasts`, `#videos`).
- **تلخيص فيديوهات يوتيوب:** بيسحب الـ Transcript بتاع الفيديو أوتوماتيك عشان يلخص محتواه مش بس العنوان.
- **دعم OPML:** تقدري تفعّلي استيراد مصادر من ريبو `zer0yu/CyberSecurityRSS` (`tiny.opml`) بسطر واحد في `sources.yaml`.
- **حماية من الإغراق في أول تشغيل:** في أول مرة بتشغليه بيسجل الأخبار القديمة عنده عشان ميغرقش الديسكورد بـ 100 رسالة قديمة، ويبدأ يبعتلك **الجديد بس** من لحظتها.

---

## خطوات التشغيل السريعة (Setup)

### 1. إنشاء Discord Webhook
1. افتحي السيرفر بتاعك على Discord ← روحي للقناة اللي عاوزة الإشعارات توصل فيها ← **Edit Channel (⚙️)**.
2. اختاري **Integrations** ← **Webhooks** ← **New Webhook**.
3. اضغطي **Copy Webhook URL**.

*(اختياري: اعملي Webhook لكل قناة لو عاوزة تفصلي الأخبار عن البودكاست والـ CVEs والفيديوهات).*

### 2. مفتاح Gemini API (مجاني)
1. ادخلي على [Google AI Studio](https://aistudio.google.com/apikey) واعملي **Create API Key**.
2. *(اختياري: لو سبتيه فاضي، البرنامج هيشتغل عادي بفلتر الكلمات المفتاحية من غير تلخيص AI).*

### 3. إعداد المشروع وتشغيله محلياً
```powershell
# 1. إنشاء بيئة بايثون وتثبيت المكتبات
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. نسخ ملف الإعدادات وتعبئة الـ Webhook و الـ Gemini Key
copy .env.example .env
# افتحي .env وحطي DISCORD_WEBHOOK_DEFAULT و GEMINI_API_KEY
```

### 4. تجربة الإشعارات وتشغيل البوت
```powershell
# تجربة فورية: هيبعت رسالتين عينة للديسكورد عشان تتأكدي إن كل حاجة شغالة
python main.py --test

# تشغيل مستمر 24/7 (هيسجل القديم أول مرة وبعدها يبعت الجديد أول بأول)
python main.py
```

---

## أوامر مفيدة (CLI Flags)
- `python main.py` — تشغيل مستمر كل `POLL_INTERVAL_MINUTES` دقيقة.
- `python main.py --test` — إرسال رسالتين عينة للديسكورد للتأكد من التوصيل.
- `python main.py --dry-run` — اختبار سحب المصادر والـ AI في التيرمينال من غير ما يبعت للديسكورد.
- `python main.py --seed` — تسجيل كل الأخبار الحالية كـ "مقروءة" بدون إرسال إشعارات.
- `python main.py --once` — تشغيل دورة فحص واحدة والخروج.

---

## التشغيل 24/7 أونلاين (Deployment)
عشان البوت يفضل شغال طول الوقت حتى لو قفلتي جهازك:
- **Oracle Cloud Free Tier (مجاني للأبد):** ارفعي الفولدر على السيرفر وشغّليه بـ `docker build -t sec-pulse . && docker run -d --restart unless-stopped --env-file .env -v $(pwd)/data:/app/data sec-pulse`.
- **Railway / Render / Fly.io:** ارفعي المشروع على GitHub ووصّليه كـ Worker باستخدام الـ `Dockerfile` الجاهز، وضيفى متغيرات `.env` في إعدادات المنصة.
