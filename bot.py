import base64
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import requests
from bs4 import BeautifulSoup
import telebot

TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN", "").strip()
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/interactions"
GEMINI_MODEL = "gemini-4-hydrogen"

if not TELEGRAM_TOKEN or not GEMINI_API_KEY:
    raise RuntimeError("Settings -> Secrets e TELEGRAM_TOKEN ar GEMINI_API_KEY add koro!")

SYSTEM_PROMPT = """
You are a fast social media policy & scam violation detector.
Check the submitted link info, text, or screenshot against Meta (Instagram/Facebook) Community Standards and online scam patterns.
Reply briefly in Banglish/Bengali (max 120 words, no extra fluff) in this exact format:

- Risk Level: [High Risk / Medium Risk / Low Risk / Safe]
- Violated Rules: [Exact Meta policy or scam rules violated]
- Red Flags: [Short clues seen]
- Report Category: [Exact manual report option on Insta/FB]
- Tip: [1 short line]

Never invent facts not present in the input.
"""


class PingHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"Bot is alive 24/7!")

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def log_message(self, format, *args):
        pass


def start_keepalive_server():
    port = int(os.environ.get("PORT", 7860))
    HTTPServer(("0.0.0.0", port), PingHandler).serve_forever()


def _collect_texts(obj, out):
    if isinstance(obj, list):
        for item in obj:
            _collect_texts(item, out)
    elif isinstance(obj, dict):
        if obj.get("type") in ("thought", "thinking", "reasoning") or obj.get("thought") is True:
            return
        for str_key in ("text", "content", "output", "value", "answer"):
            val = obj.get(str_key)
            if isinstance(val, str) and val.strip():
                out.append(val.strip())
                return
        for nested_key in ("outputs", "steps", "candidates", "content", "parts", "message", "messages", "output", "result", "response", "data"):
            if nested_key in obj and not isinstance(obj[nested_key], str):
                _collect_texts(obj[nested_key], out)


def _strip_signatures(obj):
    if isinstance(obj, dict):
        return {k: _strip_signatures(v) for k, v in obj.items() if k != "signature"}
    if isinstance(obj, list):
        return [_strip_signatures(i) for i in obj]
    return obj


def extract_text(data):
    texts = []
    if isinstance(data, dict):
        if "outputs" in data:
            _collect_texts(data["outputs"], texts)
        if not texts and "steps" in data:
            _collect_texts(data["steps"], texts)
        if not texts:
            _collect_texts(data, texts)
    if texts:
        return "\n\n".join(texts)
    return str(_strip_signatures(data))[:3500]


def call_gemini_text(prompt):
    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": GEMINI_API_KEY,
    }
    payload = {"model": GEMINI_MODEL, "input": prompt}
    res = requests.post(GEMINI_URL, headers=headers, json=payload, timeout=(15, 180))
    if not res.ok:
        raise RuntimeError(f"HTTP {res.status_code}: {res.text[:300]}")
    return extract_text(res.json())


def call_gemini_image(prompt, b64_img):
    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": GEMINI_API_KEY,
    }
    payloads = [
        {
            "model": GEMINI_MODEL,
            "input": [
                {"type": "text", "text": prompt},
                {"type": "image", "data": b64_img, "mime_type": "image/jpeg"},
            ],
        },
        {
            "model": GEMINI_MODEL,
            "input": [
                {"type": "text", "text": prompt},
                {"type": "image", "uri": f"data:image/jpeg;base64,{b64_img}"},
            ],
        },
    ]
    last_err = ""
    for payload in payloads:
        res = requests.post(GEMINI_URL, headers=headers, json=payload, timeout=(15, 180))
        if res.ok:
            return extract_text(res.json())
        last_err = f"HTTP {res.status_code}: {res.text[:300]}"
    raise RuntimeError(last_err)


def fetch_public_preview(raw_url):
    url = raw_url if raw_url.startswith(("http://", "https://")) else f"https://{raw_url}"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0 Safari/537.36",
        "Accept-Language": "en-US,en;q=0.9",
    }
    try:
        r = requests.get(url, headers=headers, timeout=10, allow_redirects=True)
        soup = BeautifulSoup(r.text, "html.parser")

        title = soup.title.string.strip() if soup.title and soup.title.string else ""
        og_title = soup.find("meta", property="og:title")
        og_desc = soup.find("meta", property="og:description")
        meta_desc = soup.find("meta", attrs={"name": "description"})

        parts = []
        if og_title and og_title.get("content"):
            parts.append(f"Title: {og_title['content'].strip()}")
        elif title:
            parts.append(f"Title: {title}")

        desc_val = (og_desc.get("content") if og_desc else "") or (meta_desc.get("content") if meta_desc else "")
        if desc_val.strip():
            parts.append(f"Description/Bio: {desc_val.strip()}")

        combined = "\n".join(parts)
        low = combined.lower()
        blocked = (
            not combined
            or "log in" in low
            or "sign up" in low
            or low.strip() in ("title: instagram", "title: facebook")
        )
        return url, combined, blocked
    except Exception as e:
        return url, f"Fetch error: {e}", True


threading.Thread(target=start_keepalive_server, daemon=True).start()
bot = telebot.TeleBot(TELEGRAM_TOKEN)


@bot.message_handler(commands=["start", "help"])
def send_welcome(message):
    bot.reply_to(
        message,
        "Violation Detector Bot ready!\n\n"
        "1. Insta/FB link pathao\n"
        "2. Profile/post-er Screenshot pathao (shobcheye accurate)\n"
        "3. Bio/caption/scam DM text pathao",
    )


@bot.message_handler(content_types=["photo"])
def handle_photo(message):
    status = bot.reply_to(message, "Screenshot analyze kortesi (10-40 sec lagte pare)...")
    try:
        photo_obj = message.photo[-2] if len(message.photo) > 1 else message.photo[-1]
        file_info = bot.get_file(photo_obj.file_id)
        img_bytes = bot.download_file(file_info.file_path)
        b64_img = base64.b64encode(img_bytes).decode("utf-8")
        caption = message.caption or "No extra text"

        prompt = f"{SYSTEM_PROMPT}\n\nUser note: {caption}\nAnalyze this screenshot."
        result = call_gemini_image(prompt, b64_img)
        bot.edit_message_text(result[:4000], message.chat.id, status.message_id)
    except Exception as e:
        bot.edit_message_text(f"Error: {e}", message.chat.id, status.message_id)


@bot.message_handler(content_types=["text"])
def handle_text(message):
    text = (message.text or "").strip()
    if len(text) < 4:
        bot.reply_to(message, "Link, screenshot, ba ektu detail text pathao.")
        return

    status = bot.reply_to(message, "Checking violations...")
    try:
        url_match = re.search(
            r"(https?://\S+|(?:www\.)?(?:instagram\.com|facebook\.com|fb\.com|m\.facebook\.com)/\S+)",
            text,
            re.IGNORECASE,
        )

        if url_match:
            url, preview, blocked = fetch_public_preview(url_match.group(1))
            if blocked:
                prompt = (
                    f"{SYSTEM_PROMPT}\n\n"
                    f"Submitted URL: {url}\nExtra text: {text}\n"
                    "Note: Platform hid details behind login wall. Check URL/text clues and tell user to send a screenshot for full check."
                )
            else:
                prompt = (
                    f"{SYSTEM_PROMPT}\n\n"
                    f"Submitted URL: {url}\nPublic Preview:\n{preview}\nExtra text: {text}"
                )
        else:
            prompt = f"{SYSTEM_PROMPT}\n\nSubmitted Content:\n{text}"

        result = call_gemini_text(prompt)
        bot.edit_message_text(result[:4000], message.chat.id, status.message_id)
    except Exception as e:
        bot.edit_message_text(f"Error: {e}", message.chat.id, status.message_id)


print("Bot live 24/7!")
bot.remove_webhook()
bot.infinity_polling(skip_pending=True, timeout=60, long_polling_timeout=60)
