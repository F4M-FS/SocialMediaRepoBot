import asyncio
import os
from dotenv import load_dotenv
from google import genai
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters

load_dotenv()

TELEGRAM_TOKEN = os.getenv("9032358040:AAH7ji_ww8ZDMjn8CFWbf-5GfMwFsxmmxw8")
GEMINI_API_KEY = os.getenv("AQ.Ab8RN6JW51CZHihKm6bU3quGZcejuc3PSUpp5kigeXNgqbM_gA")

client = genai.Client(api_key=GEMINI_API_KEY)

SYSTEM_PROMPT = """
You are a social media policy and scam compliance analyzer.
Analyze the user-submitted text (a social media bio, post caption, comment, or DM) against:
1. Meta (Instagram & Facebook) Community Standards (Fraud & Scams, Impersonation, Phishing, Spam, Harassment/Bullying, Hate Speech, Intellectual Property/Copyright, Regulated Goods).
2. General online fraud / cyber-scam indicators (fake investment, advance-fee fraud, fake brand giveaway, urgency traps, suspicious off-platform payment requests).

Respond concisely in clear Bengali/Banglish or English (matching the input tone) using this exact structure:

- Violation Status: [High Risk / Medium Risk / Low Risk / No Clear Violation]
- Violated Policies / Rules: [Bullet list of exact Meta Community Standards or scam rules triggered]
- Red Flags Found: [Specific words, claims, or patterns in the text that indicate a violation]
- Recommended Report Category: [Exact category to pick when manually reporting on Instagram/Facebook]
- Safety Advice: [1 short practical tip to protect clients]

Never fabricate facts that are not in the submitted text.
"""


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    welcome_text = (
        "Policy & Scam Detector Bot active!\n\n"
        "Jekono suspicious Instagram/Facebook post-er caption, bio, ba DM text "
        "ekhane paste kore pathao.\n\n"
        "Ami analyze kore bole dibo:\n"
        "1. Kon kon Community Rule / Scam Law violate hocche\n"
        "2. Ki ki red flag ache\n"
        "3. Officially report korar shomoy kon category select korbe"
    )
    await update.message.reply_text(welcome_text)


def analyze_content(text: str) -> str:
    response = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=f"{SYSTEM_PROMPT}\n\nSubmitted Content:\n{text}",
    )
    return response.text


async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_text = update.message.text
    if not user_text or len(user_text.strip()) < 5:
        await update.message.reply_text("Ektu detail text (bio, caption, ba message) pathao analyze korar jonne.")
        return

    status_msg = await update.message.reply_text("Analyzing policies and red flags...")

    try:
        result = await asyncio.to_thread(analyze_content, user_text)
        await status_msg.edit_text(result)
    except Exception as e:
        await status_msg.edit_text(f"Analysis failed: {e}")


def main() -> None:
    if not TELEGRAM_TOKEN or not GEMINI_API_KEY:
        raise ValueError("Missing TELEGRAM_BOT_TOKEN or GEMINI_API_KEY in environment variables.")

    app = Application.builder().token(TELEGRAM_TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_message))

    print("Bot is running...")
    app.run_polling()


if __name__ == "__main__":
    main()
