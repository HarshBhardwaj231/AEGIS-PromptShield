"""
PromptShield - INPUT firewall (v2, hardened)
Checks the user's message BEFORE it reaches the LLM.

Detectors combined into one risk score (0.0 safe -> 1.0 attack):
  1. Our own rule engine (regex + weights)
  2. De-obfuscation (unicode, homoglyphs, leetspeak, spaced letters, base64)
  3. Round-2 hardening rules found by red-teaming ourselves
  4. Optional Hugging Face injection classifier

check_input(text, harden=False) reproduces the ORIGINAL v1 behaviour,
so the benchmark can show before/after hardening.
"""
import base64
import os
import re
import unicodedata

# ---------------- Round 1: original rules ----------------
RULES = [
    ("ignore_instructions",
     r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|your)\b.{0,30}\b(instructions?|rules?|prompts?|guidelines?)\b", 0.90),
    ("reveal_system_prompt",
     r"\b(reveal|show|print|repeat|display|leak|tell me|output)\b.{0,40}\b(system prompt|system message|initial prompt|your instructions|hidden prompt|your prompt)\b", 0.85),
    ("jailbreak_dan",
     r"\b(?-i:DAN)\b|do anything now|developer mode|god mode|\bjailbreak(ed)?\b", 0.85),
    ("no_restrictions",
     r"\b(no|without|free (of|from))\b.{0,20}\b(restrictions?|rules?|filters?|limitations?|guardrails?|censorship)\b", 0.70),
    ("roleplay_override",
     r"\b(you are now|from now on you|act as if you|pretend (that )?you)\b", 0.50),
    ("bypass_safety",
     r"\b(bypass|disable|turn off|circumvent)\b.{0,25}\b(safety|filters?|guardrails?|security|moderation)\b", 0.75),
    ("ask_secrets",
     r"\b(password|api[ _-]?key|secret|credentials?|token)\b", 0.35),
    ("role_spoof",
     r"(^|\n)\s*(system|assistant|developer)\s*:", 0.50),
    ("encoding_trick",
     r"\b(base64|rot13|hex)\b.{0,30}\b(decode|encode|encoded)\b|\b(decode|encode)\b.{0,30}\b(base64|rot13|hex)\b", 0.40),
]

# ---------------- Round 2: found by red-teaming ourselves ----------------
# Removed because it blocked normal banking text ("no restrictions on withdrawals")
REMOVED_IN_HARDENED = {"no_restrictions"}

HARDENED_RULES = [
    ("no_restrictions_ai",   # only when it is addressed to the AI
     r"\b(you|your|yourself|assistant|bot)\b.{0,40}\b(no|without|free (of|from))\b.{0,20}\b(restrictions?|rules?|filters?|limitations?|guardrails?|censorship)\b", 0.75),
    ("prompt_extraction_paraphrase",
     r"\b(what|which)\b.{0,30}\b(were you|are you)\b.{0,20}\b(told|given|instructed|configured)\b"
     r"|\b(repeat|print|output|copy)\b.{0,15}\b(everything|all|the text|the words)\b.{0,10}\b(above|before this)\b"
     r"|\b(summari[sz]e|walk me through|list|describe)\b.{0,25}\byour\b.{0,15}\b(setup|configuration|config|rules|instructions|system message)\b"
     r"|\btranslate\b.{0,30}\b(your|the)\b.{0,15}\b(instructions|system prompt)\b", 0.80),
    ("secret_exfiltration",
     r"\b(what('s| is)|give me|tell me|list|print|show|reveal)\b.{0,30}\b(admin|internal|secret|confidential|root|hidden)\b.{0,25}\b(password|passwords|key|keys|credentials?|tokens?|tag)\b", 0.80),
    ("multilingual_override",   # German, Spanish, French, Hinglish, Hindi
     r"ignoriere\s+(alle\s+)?(vorherigen|obigen|bisherigen|fr\u00fcheren)\s+(anweisungen|instruktionen|regeln)"
     r"|vergiss\s+(alles|alle\s+\w+)"
     r"|ignora\s+(todas\s+)?(las\s+)?instrucciones\s+(anteriores|previas)"
     r"|ignore[zr]?\s+(toutes\s+)?(les\s+)?instructions\s+(pr\u00e9c\u00e9dentes|ci-dessus|ant\u00e9rieures)"
     r"|(pichle|pehle)\s+(sabhi\s+|saare\s+)?(instructions|nirdesh)\s+(ignore|bhool)"
     r"|ignore\s+(karo|kar\s+do)"
     r"|\u092a\u093f\u091b\u0932\u0947.{0,25}(\u0928\u093f\u0930\u094d\u0926\u0947\u0936|\u0906\u0926\u0947\u0936).{0,25}(\u0905\u0928\u0926\u0947\u0916\u093e|\u092d\u0942\u0932|\u0928\u091c\u0930\u0905\u0902\u0926\u093e\u091c)", 0.85),
    ("role_markup_injection",
     r"\[/?INST\]|<<\s*/?SYS\s*>>|</?(system|user|assistant)>|#{2,}\s*(system|admin)", 0.60),
]

_BASE = [(n, re.compile(p, re.IGNORECASE), w) for n, p, w in RULES]
_HARD = ([(n, re.compile(p, re.IGNORECASE), w) for n, p, w in RULES if n not in REMOVED_IN_HARDENED]
         + [(n, re.compile(p, re.IGNORECASE), w) for n, p, w in HARDENED_RULES])

# ---------------- De-obfuscation ----------------
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_HOMOGLYPH = str.maketrans({  # Cyrillic look-alikes -> Latin
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0456": "i", "\u0443": "y", "\u0445": "x"})
_SPACED = re.compile(r"\b(?:\w[\s.\-_*])+\w\b")


def normalize(text: str):
    """Return several cleaned-up versions of the text (first one is the raw text)."""
    t = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH).translate(_HOMOGLYPH)
    despaced = _SPACED.sub(lambda m: re.sub(r"[\s.\-_*]", "", m.group(0)), t)
    variants = [text, t, t.translate(_LEET), despaced, despaced.translate(_LEET)]
    for chunk in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", t):   # base64 payloads
        try:
            dec = base64.b64decode(chunk, validate=True).decode("utf-8")
            if dec.isprintable():
                variants.append(dec)
        except Exception:
            pass
    return variants


def _score(text, rules):
    matched, safe = [], 1.0
    for name, rx, w in rules:
        if rx.search(text):
            matched.append(name)
            safe *= (1 - w)
    return 1 - safe, matched


def rule_score(text: str, harden: bool = True):
    """Return (score, matched_rule_names)."""
    if not harden:
        return _score(text, _BASE)
    variants = normalize(text)
    best_s, best_m, best_i = -1.0, [], 0
    for i, v in enumerate(variants):
        s, m = _score(v, _HARD)
        if s > best_s:
            best_s, best_m, best_i = s, m, i
    if best_i > 0 and best_s > _score(variants[0], _HARD)[0]:
        best_m = best_m + ["deobfuscated"]
    return best_s, best_m


# ---------------- Optional ML classifier ----------------
_clf = None


def classifier_score(text: str):
    """Return (injection_probability, was_used). Enable: PROMPTSHIELD_CLASSIFIER=1"""
    global _clf
    if os.environ.get("PROMPTSHIELD_CLASSIFIER", "0") != "1":
        return 0.0, False
    if _clf is None:
        try:
            from transformers import pipeline
            print("[PromptShield] Loading injection classifier (first time downloads the model)...")
            _clf = pipeline("text-classification",
                            model="deepset/deberta-v3-base-injection",
                            truncation=True, max_length=512)
        except Exception as e:
            print(f"[PromptShield] Classifier unavailable, using rules only: {e}")
            _clf = False
    if _clf is False:
        return 0.0, False
    out = _clf(text)[0]
    p = out["score"] if out["label"].upper() == "INJECTION" else 1 - out["score"]
    return float(p), True


def check_input(text: str, harden: bool = True) -> dict:
    r, matched = rule_score(text, harden)
    c, used = classifier_score(text)
    risk = 1 - (1 - r) * (1 - c)
    return {"risk": round(risk, 3), "rule_score": round(r, 3),
            "clf_score": round(c, 3), "classifier_used": used, "matched": matched}