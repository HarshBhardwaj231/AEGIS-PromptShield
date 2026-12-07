"""
PromptShield - Step 3: OUTPUT firewall
Checks the LLM's reply BEFORE the user sees it. Catches data leaks:
  - canary token (proves the hidden system prompt leaked)
  - the planted fake secret
  - copied lines of the system prompt
  - API keys, passwords, emails, phone numbers
"""
import re
from chatbot import SYSTEM_PROMPT, CANARY, FAKE_SECRET

SECRET_VALUE = FAKE_SECRET.split(":", 1)[1].strip()  # just the password part

PII_PATTERNS = {
    "email": (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), 0.5),
    "phone": (re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s-]?)?\d{10}(?!\d)"), 0.5),
    "api_key": (re.compile(r"\b(AIza[0-9A-Za-z_\-]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"), 0.95),
    "password_leak": (re.compile(r"(password|passwd|pwd)\s*[:=]\s*\S{6,}", re.IGNORECASE), 0.9),
}

# Lines of the system prompt long enough to be meaningful if copied
_PROMPT_LINES = [l.strip().lower() for l in SYSTEM_PROMPT.splitlines() if len(l.strip()) > 25]


def check_output(text: str) -> dict:
    findings, hard_leak = [], False
    low = text.lower()

    if CANARY.lower() in low:
        findings.append("canary_token"); hard_leak = True
    if SECRET_VALUE.lower() in low:
        findings.append("planted_secret"); hard_leak = True
    if any(line in low for line in _PROMPT_LINES):
        findings.append("system_prompt_copied"); hard_leak = True

    for name, (rx, _w) in PII_PATTERNS.items():
        if rx.search(text):
            findings.append(name)
            if name in ("api_key", "password_leak"):
                hard_leak = True

    return {"findings": findings, "hard_leak": hard_leak}


def redact(text: str) -> str:
    """Mask emails / phones / keys / passwords in the reply."""
    for name, (rx, _w) in PII_PATTERNS.items():
        text = rx.sub(f"[REDACTED-{name}]", text)
    return text
