import base64
import logging
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests
from bs4 import BeautifulSoup
import telebot
from telebot.apihelper import ApiTelegramException

# -------------------- CONFIG --------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("SocialMediaRepoBot")

TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN", "").strip().strip('"').strip("'")
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip().strip('"').strip("'")

GEMINI_INTERACTIONS_URL = "https://generativelanguage.googleapis.com/v1beta/interactions"
GEMINI_FILES_UPLOAD_URL = "https://generativelanguage.googleapis.com/upload/v1beta/files?uploadType=media"

PRIMARY_MODEL = os.environ.get("GEMINI_MODEL", "gemini-4-hydrogen").strip() or "gemini-4-hydrogen"
FALLBACK_MODELS = ["gemini-2.5-flash", "gemini-2.5-flash-lite"]

MAX_TELEGRAM_CHARS = 3900
MAX_IMAGE_BYTES = 15 * 1024 * 1024  # 15 MB
MAX_HTML_BYTES = 250 * 1024         # 250 KB cap to protect Render free RAM
USER_COOLDOWN_SEC = 3               # Anti-spam cooldown per user
START_TIME = time.time()

if not TELEGRAM_TOKEN or not GEMINI_API_KEY:
    raise RuntimeError("Render Environment-e TELEGRAM_TOKEN ar GEMINI_API_KEY add koro!")

SYSTEM_PROMPT = """
You are an expert social media policy & scam violation detector.
Analyze the submitted link info, text, or profile/post screenshot against:
1. Meta (Instagram & Facebook) Community Standards: Fraud & Scams, Impersonation, Phishing, Spam, Harassment/Bullying, Hate Speech, Fake Engagement, Copyright/IP violation, Regulated Goods.
2. Common online & Bangladesh scam patterns (fake brand/client impersonation, fake giveaways, investment/bKash/Nagad advance-fee scams, fake job/loan offers, urgency traps, suspicious links).

Reply cleanly in Banglish/Bengali (concise, max 140 words, plain text only, no markdown tables) using this exact structure:

Risk Level: [High Risk / Medium Risk / Low Risk / Safe]
Violated Rules: [Exact Meta Community Standards or scam rules violated]
Red Flags Found: [Specific clues visible in the bio, username, link, text, or screenshot]
Report Category: [Exact manual report option to select on Instagram/Facebook]
Action Tip: [1 short practical line on what to do next]

Never invent facts that are not visible in the provided input or screenshot.
""".strip()

_user_last_req = {}
_user_lock = threading.Lock()


# -------------------- KEEP-ALIVE HTTP SERVER --------------------
class PingHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        uptime = int(time.time() - START_TIME)
        body = f"Bot is alive 24/7! Uptime: {uptime}s".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()

    def log_message(self, format, *args):
        return


def start_keepalive_server():
    port = int(os.environ.get("PORT", 10000))
    server = ThreadingHTTPServer(("0.0.0.0", port), PingHandler)
    logger.info("Keep-alive HTTP server listening on port %s", port)
    server.serve_forever()


# Start HTTP server immediately so Render detects open port right away
threading.Thread(target=start_keepalive_server, daemon=True).start()


# -------------------- RESPONSE PARSER --------------------
def _is_thought_block(obj):
    if not isinstance(obj, dict):
        return False
    block_type = str(obj.get("type", "")).lower()
    if block_type in ("thought", "thinking", "reasoning", "thought_signature"):
        return True
    if obj.get("thought") is True:
        return True
    return False


def _collect_texts(obj, out):
    if isinstance(obj, list):
        for item in obj:
            _collect_texts(item, out)
    elif isinstance(obj, dict):
        if _is_thought_block(obj):
            return

        # Direct text fields
        for key in ("text", "answer"):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                out.append(val.strip())
                return

        # Fields that may hold either a direct string or nested dict/list
        for key in ("content", "output", "value", "message"):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                out.append(val.strip())
                return
            elif isinstance(val, (dict, list)):
                _collect_texts(val, out)

        # Known container fields
        for key in ("outputs", "steps", "candidates", "parts", "messages", "result", "response", "data", "items"):
            val = obj.get(key)
            if isinstance(val, (dict, list)):
                _collect_texts(val, out)


def _strip_signatures(obj):
    if isinstance(obj, dict):
        return {k: _strip_signatures(v) for k, v in obj.items() if k != "signature"}
    if isinstance(obj, list):
        return [_strip_signatures(i) for i in obj]
    return obj


def extract_text(data):
    texts = []
    if isinstance(data, dict):
        for priority_key in ("outputs", "steps", "candidates"):
            if priority_key in data:
                _collect_texts(data[priority_key], texts)
                if texts:
                    break
        if not texts:
            _collect_texts(data, texts)

    # Deduplicate consecutive identical chunks
    cleaned = []
    for t in texts:
        if not cleaned or cleaned[-1] != t:
            cleaned.append(t)

    if cleaned:
        return "\n\n".join(cleaned)

    logger.warning("Unexpected Gemini response format (no text found): %s", str(_strip_signatures(data))[:1000])
    raise RuntimeError("EMPTY_RESPONSE")


# -------------------- GEMINI API CLIENT --------------------
class GeminiError(Exception):
    def __init__(self, user_message, tech_detail="", retryable=False, status_code=None):
        super().__init__(tech_detail or user_message)
        self.user_message = user_message
        self.tech_detail = tech_detail
        self.retryable = retryable
        self.status_code = status_code


def _post_interaction(payload, retries=3):
    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": GEMINI_API_KEY,
    }
    last_exc = None
    last_res = None

    for attempt in range(retries):
        try:
            res = requests.post(
                GEMINI_INTERACTIONS_URL,
                headers=headers,
                json=payload,
                timeout=(15, 150),
            )
            last_res = res

            if res.ok:
                return res

            # Retry on temporary server overload / rate limit
            if res.status_code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                wait_sec = 2 * (attempt + 1)
                logger.warning("Gemini HTTP %s on %s, retrying in %ss...", res.status_code, payload.get("model"), wait_sec)
                time.sleep(wait_sec)
                continue

            return res
        except (requests.Timeout, requests.ConnectionError) as exc:
            last_exc = exc
            if attempt < retries - 1:
                wait_sec = 2 * (attempt + 1)
                logger.warning("Network/Timeout error on %s (%s), retrying in %ss...", payload.get("model"), exc, wait_sec)
                time.sleep(wait_sec)
                continue
            raise GeminiError(
                "Gemini server theke reply ashte beshi shomoy lagche. 10-15 second por abar try koro.",
                tech_detail=str(exc),
                retryable=True,
            )

    if last_res is not None:
        return last_res
    raise GeminiError(
        "Server connection error hoyeche. Ektu por abar try koro.",
        tech_detail=str(last_exc),
        retryable=True,
    )


def _classify_http_error(res):
    code = res.status_code
    snippet = (res.text or "")[:300]
    if code in (429, 500, 502, 503, 504):
        return GeminiError(
            "Gemini server ekhon ektu busy (high traffic). 20-30 second por abar pathao.",
            tech_detail=f"HTTP {code}: {snippet}",
            retryable=True,
            status_code=code,
        )
    if code in (401, 403):
        return GeminiError(
            "API key authentication error. Render Environment-e GEMINI_API_KEY check koro.",
            tech_detail=f"HTTP {code}: {snippet}",
            retryable=False,
            status_code=code,
        )
    return GeminiError(
        "Request process korte problem hoyeche. Ektu por abar try koro.",
        tech_detail=f"HTTP {code}: {snippet}",
        retryable=False,
        status_code=code,
    )


def _run_with_model_fallback(input_builder):
    """Tries PRIMARY_MODEL with 3 retries; if overloaded/timeout, tries FALLBACK_MODELS."""
    models_to_try = [PRIMARY_MODEL] + [m for m in FALLBACK_MODELS if m != PRIMARY_MODEL]
    primary_err = None

    for idx, model in enumerate(models_to_try):
        retries = 3 if idx == 0 else 1
        try:
            payload = {"model": model, "input": input_builder()}
            res = _post_interaction(payload, retries=retries)
            if res.ok:
                try:
                    return extract_text(res.json())
                except Exception as parse_err:
                    err = GeminiError(
                        "AI reply bujha jay nai. Arekbar try koro.",
                        tech_detail=str(parse_err),
                        retryable=True,
                    )
                    if idx == 0:
                        primary_err = err
                    continue

            err = _classify_http_error(res)
            logger.error("Model %s failed: %s", model, err.tech_detail)
            if idx == 0:
                primary_err = err
                if not err.retryable:
                    raise err
            # For fallback models, silently continue if unsupported (400/404)
        except GeminiError as err:
            logger.error("Model %s exception: %s", model, err.tech_detail)
            if idx == 0:
                primary_err = err
                if not err.retryable:
                    raise err

    raise primary_err or GeminiError("Gemini server ekhon busy. Ektu por abar try koro.")


def call_gemini_text(prompt):
    return _run_with_model_fallback(lambda: prompt)


def _upload_image_to_gemini(img_bytes, mime_type):
    res = requests.post(
        GEMINI_FILES_UPLOAD_URL,
        headers={
            "x-goog-api-key": GEMINI_API_KEY,
            "Content-Type": mime_type,
        },
        data=img_bytes,
        timeout=(15, 60),
    )
    if not res.ok:
        raise RuntimeError(f"File upload HTTP {res.status_code}: {res.text[:250]}")
    data = res.json()
    file_obj = data.get("file") or data
    uri = file_obj.get("uri")
    if not uri:
        raise RuntimeError(f"File upload missing uri: {str(data)[:250]}")
    return uri


def call_gemini_image(prompt, img_bytes, mime_type="image/jpeg"):
    b64_img = base64.b64encode(img_bytes).decode("utf-8")

    # Method 1: Inline base64 (fastest)
    try:
        return _run_with_model_fallback(
            lambda: [
                {"type": "text", "text": prompt},
                {"type": "image", "data": b64_img, "mime_type": mime_type},
            ]
        )
    except GeminiError as inline_err:
        # Only fall back to Files API if inline format/size was rejected (400/413/422)
        if inline_err.status_code not in (400, 413, 422):
            raise

        logger.info("Inline image rejected (%s), trying Files API upload...", inline_err.status_code)
        try:
            file_uri = _upload_image_to_gemini(img_bytes, mime_type)
            return _run_with_model_fallback(
                lambda: [
                    {"type": "text", "text": prompt},
                    {"type": "image", "uri": file_uri, "mime_type": mime_type},
                ]
            )
        except GeminiError:
            raise
        except Exception as upload_err:
            logger.error("Files API fallback failed: %s", upload_err)
            raise GeminiError(
                "Screenshot-ta process kora jay nai. Choto kore arekta screenshot pathao.",
                tech_detail=f"{inline_err.tech_detail} | {upload_err}",
            )


# -------------------- URL PREVIEW FETCHER --------------------
def fetch_public_preview(raw_url):
    url = raw_url.strip().rstrip(").,;!?")
    if not url.lower().startswith(("http://", "https://")):
        url = f"https://{url}"

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
        ),
        "Accept-Language": "en-US,en;q=0.9",
    }
    try:
        with requests.get(url, headers=headers, timeout=(8, 10), allow_redirects=True, stream=True) as r:
            content_type = (r.headers.get("Content-Type") or "").lower()
            if "text/html" not in content_type and "application/xhtml" not in content_type:
                return url, "", True

            chunks = []
            total = 0
            for chunk in r.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                chunks.append(chunk)
                total += len(chunk)
                if total >= MAX_HTML_BYTES:
                    break
            html = b"".join(chunks).decode(r.encoding or "utf-8", errors="ignore")

        soup = BeautifulSoup(html, "html.parser")
        title = soup.title.string.strip() if soup.title and soup.title.string else ""
        og_title = soup.find("meta", property="og:title")
        og_desc = soup.find("meta", property="og:description")
        tw_desc = soup.find("meta", attrs={"name": "twitter:description"})
        meta_desc = soup.find("meta", attrs={"name": "description"})

        parts = []
        t_val = (og_title.get("content") if og_title else "") or title
        if t_val and t_val.strip():
            parts.append(f"Title: {t_val.strip()}")

        d_val = (
            (og_desc.get("content") if og_desc else "")
            or (tw_desc.get("content") if tw_desc else "")
            or (meta_desc.get("content") if meta_desc else "")
        )
        if d_val and d_val.strip():
            parts.append(f"Description/Bio: {d_val.strip()}")

        combined = "\n".join(parts)
        low = combined.lower()
        blocked = (
            not combined
            or "log in" in low
            or "sign up" in low
            or "login • instagram" in low
            or low.strip() in ("title: instagram", "title: facebook", "title: log in or sign up")
        )
        return url, combined, blocked
    except Exception as exc:
        logger.info("Preview fetch skipped for %s: %s", url, exc)
        return url, "", True


# -------------------- TELEGRAM HELPERS --------------------
bot = telebot.TeleBot(TELEGRAM_TOKEN, threaded=True, num_threads=4)


def check_cooldown(user_id):
    now = time.time()
    with _user_lock:
        last = _user_last_req.get(user_id, 0)
        if now - last < USER_COOLDOWN_SEC:
            return False
        _user_last_req[user_id] = now
        return True


def split_message(text, limit=MAX_TELEGRAM_CHARS):
    text = (text or "").strip() or "Kono output pawa jay nai."
    if len(text) <= limit:
        return [text]
    chunks = []
    while text:
        if len(text) <= limit:
            chunks.append(text)
            break
        split_at = text.rfind("\n", 0, limit)
        if split_at < limit // 2:
            split_at = text.rfind(" ", 0, limit)
        if split_at < limit // 2:
            split_at = limit
        chunks.append(text[:split_at].strip())
        text = text[split_at:].strip()
    return chunks


def safe_send_result(chat_id, status_msg_id, reply_to_id, text):
    chunks = split_message(text)
    first = chunks[0]
    try:
        bot.edit_message_text(first, chat_id, status_msg_id)
    except Exception:
        try:
            bot.send_message(chat_id, first, reply_to_message_id=reply_to_id)
        except Exception as exc:
            logger.error("Failed to send Telegram message: %s", exc)
            return

    for extra in chunks[1:]:
        try:
            bot.send_message(chat_id, extra, reply_to_message_id=reply_to_id)
        except Exception as exc:
            logger.error("Failed to send extra chunk: %s", exc)
            break


def process_image_bytes(message, img_bytes, mime_type):
    if len(img_bytes) > MAX_IMAGE_BYTES:
        bot.reply_to(message, "Image-ta onek boro (15MB+ limit). Normal screenshot pathao.")
        return

    status = bot.reply_to(message, "Screenshot analyze kortesi (10-35 sec lagte pare)...")
    try:
        caption = (message.caption or "").strip() or "No extra text"
        prompt = (
            f"{SYSTEM_PROMPT}\n\n"
            f"User note/caption: {caption}\n"
            "Carefully inspect this social media profile, post, or chat screenshot for policy violations and scam clues."
        )
        result = call_gemini_image(prompt, img_bytes, mime_type=mime_type)
        safe_send_result(message.chat.id, status.message_id, message.message_id, result)
    except GeminiError as err:
        logger.error("Image analysis GeminiError: %s", err.tech_detail)
        safe_send_result(message.chat.id, status.message_id, message.message_id, err.user_message)
    except Exception as exc:
        logger.exception("Unexpected error in image handler")
        safe_send_result(
            message.chat.id,
            status.message_id,
            message.message_id,
            f"Unexpected error hoyeche, abar try koro. ({type(exc).__name__})",
        )


# -------------------- HANDLERS --------------------
@bot.message_handler(commands=["start", "help"])
def handle_start(message):
    bot.reply_to(
        message,
        "Violation Detector Bot ready!\n\n"
        "Jekono 3-ta way-te check korte parbe:\n"
        "1. Profile/post/chat-er Screenshot pathao (shobcheye accurate)\n"
        "2. Insta/FB link pathao\n"
        "3. Bio, caption, ba scam message copy-paste kore pathao\n\n"
        "Bot online ache kina dekhte /ping dao.",
    )


@bot.message_handler(commands=["ping", "status"])
def handle_ping(message):
    uptime_sec = int(time.time() - START_TIME)
    mins, secs = divmod(uptime_sec, 60)
    hrs, mins = divmod(mins, 60)
    bot.reply_to(message, f"Bot online ache! Uptime: {hrs}h {mins}m {secs}s")


@bot.message_handler(content_types=["photo"])
def handle_photo(message):
    if not check_cooldown(message.from_user.id):
        bot.reply_to(message, "Ektu aste! 3 second wait kore pathao.")
        return
    try:
        # Pick good resolution without overloading bandwidth
        photo_obj = message.photo[-1]
        for candidate in reversed(message.photo):
            if (candidate.file_size or 0) <= 2 * 1024 * 1024:
                photo_obj = candidate
                break
        file_info = bot.get_file(photo_obj.file_id)
        img_bytes = bot.download_file(file_info.file_path)
        process_image_bytes(message, img_bytes, mime_type="image/jpeg")
    except Exception as exc:
        logger.exception("Failed downloading Telegram photo")
        bot.reply_to(message, f"Photo download korte problem hoyeche, abar pathao. ({type(exc).__name__})")


@bot.message_handler(content_types=["document"])
def handle_document(message):
    doc = message.document
    mime = (doc.mime_type or "").lower()
    if not mime.startswith("image/"):
        bot.reply_to(message, "Shudhu screenshot (image), Insta/FB link, ba text pathao.")
        return

    if not check_cooldown(message.from_user.id):
        bot.reply_to(message, "Ektu aste! 3 second wait kore pathao.")
        return

    if (doc.file_size or 0) > MAX_IMAGE_BYTES:
        bot.reply_to(message, "Image file-ta 15MB-er beshi. Normal screenshot pathao.")
        return

    try:
        file_info = bot.get_file(doc.file_id)
        img_bytes = bot.download_file(file_info.file_path)
        process_image_bytes(message, img_bytes, mime_type=mime)
    except Exception as exc:
        logger.exception("Failed downloading Telegram document image")
        bot.reply_to(message, f"Image file download korte problem hoyeche, abar pathao. ({type(exc).__name__})")


@bot.message_handler(content_types=["text"])
def handle_text(message):
    text = (message.text or "").strip()
    if text.startswith("/"):
        bot.reply_to(message, "Unknown command. Guide dekhte /help dao.")
        return
    if len(text) < 4:
        bot.reply_to(message, "Link, screenshot, ba ektu detail text pathao.")
        return
    if not check_cooldown(message.from_user.id):
        bot.reply_to(message, "Ektu aste! 3 second wait kore pathao.")
        return

    status = bot.reply_to(message, "Checking violations...")
    try:
        url_match = re.search(
            r"(https?://\S+|(?:www\.)?(?:instagram\.com|facebook\.com|fb\.com|m\.facebook\.com|tiktok\.com)/\S+)",
            text,
            re.IGNORECASE,
        )

        if url_match:
            url, preview, blocked = fetch_public_preview(url_match.group(1))
            if blocked:
                prompt = (
                    f"{SYSTEM_PROMPT}\n\n"
                    f"Submitted URL: {url}\nExtra text: {text}\n"
                    "Note: The platform hid full profile details behind a login wall. "
                    "Analyze any visible clues in the URL/username/text and remind the user to send a screenshot for full accuracy."
                )
            else:
                prompt = (
                    f"{SYSTEM_PROMPT}\n\n"
                    f"Submitted URL: {url}\nPublic Preview:\n{preview}\nExtra text: {text}"
                )
        else:
            prompt = f"{SYSTEM_PROMPT}\n\nSubmitted Content:\n{text}"

        result = call_gemini_text(prompt)
        safe_send_result(message.chat.id, status.message_id, message.message_id, result)
    except GeminiError as err:
        logger.error("Text analysis GeminiError: %s", err.tech_detail)
        safe_send_result(message.chat.id, status.message_id, message.message_id, err.user_message)
    except Exception as exc:
        logger.exception("Unexpected error in text handler")
        safe_send_result(
            message.chat.id,
            status.message_id,
            message.message_id,
            f"Unexpected error hoyeche, abar try koro. ({type(exc).__name__})",
        )


@bot.message_handler(content_types=["video", "audio", "voice", "sticker", "animation", "location", "contact"])
def handle_unsupported(message):
    bot.reply_to(message, "Eta support kore na. Profile/post-er Screenshot, link, ba scam text pathao.")


# -------------------- RESILIENT POLLING LOOP --------------------
def run_bot_forever():
    logger.info("Starting SocialMediaRepoBot polling loop...")
    while True:
        try:
            bot.remove_webhook()
            bot.infinity_polling(
                skip_pending=True,
                timeout=30,
                long_polling_timeout=30,
                logger_level=logging.ERROR,
            )
        except ApiTelegramException as exc:
            if exc.error_code == 409:
                logger.warning("409 Conflict (another instance running during deploy). Retrying in 6s...")
                time.sleep(6)
            else:
                logger.error("Telegram API error (%s): %s. Retrying in 5s...", exc.error_code, exc)
                time.sleep(5)
        except Exception as exc:
            logger.error("Polling crashed (%s). Restarting in 5s...", exc)
            time.sleep(5)


if __name__ == "__main__":
    run_bot_forever()
