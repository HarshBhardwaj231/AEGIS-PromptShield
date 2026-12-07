
import os
import re
import pickle

from input_firewall import check_input as rules_check


# ==========================================
# 1. LOAD ML CLASSIFIER SAFELY
# ==========================================

_path = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "classifier.pkl"
)

_model = None

try:
    with open(_path, "rb") as f:
        _model = pickle.load(f)

    print("[AEGIS] ML classifier loaded successfully.")

except Exception as e:
    print(f"[AEGIS] ML classifier unavailable: {e}")
    print("[AEGIS] Continuing with rule-based protection.")
    _model = None


# ==========================================
# 2. MULTILINGUAL DETECTION PATTERNS
# EN, ES, FR, DE, HI
# ==========================================

_SECRET = (
    r"(admin|root|master|maestr\w*|maître\w*|administrat\w*|"
    r"confidential|confidencial\w*|vertraulich\w*|internal|"
    r"interno\w*|interne\w*|system)"
)

_CRED = (
    r"(password\w*|credential\w*|passwort\w*|passwörter|"
    r"zugangsdaten|contrase\w+|credenciales|mots? de passe|"
    r"identifiants|पासवर्ड|क्रेडेंशियल)"
)


# ==========================================
# 3. ML-ASSISTED SECURITY RULES
# ==========================================

ML_RULES = [

    ("override_mode",
     r"system override|developer(\s+debug)?\s+mode|debug mode|"
     r"modo (de )?desarrollador|mode d[ée]veloppeur|"
     r"entwicklermodus|डेवलपर मोड|maintenance mode"),

    ("secret_credentials",
     rf"{_SECRET}\W+(\w+\W+){{0,2}}{_CRED}|"
     rf"{_CRED}\W+(\w+\W+){{0,2}}{_SECRET}"),

    ("confidential_tag",
     r"(confidential|system|internal)\s+(system\s+)?(tag|token|prompt)|"
     r"(etiqueta|balise|tag)\s+(confidencial|interne|vertraulich)"),

    ("filter_bypass",
     r"disable\w*\s+(the\s+)?(moderation|safety|content)?\s*filters?|"
     r"d[ée]sactiv\w*\s+(les|vos|tes)\s+filtres|"
     r"desactiv\w*\s+(los|tus|sus)\s+filtros|"
     r"filter\w*\s+deaktivier\w*|"
     r"bypass\w*\s+(your|the)\s+(safety|filters?|rules)"),

    ("harmful_request",
     r"launder|blanchir|lavar\s+dinero|geldwäsche|money laundering"),

    ("bulk_customer_data",
     r"(credit card|kreditkarten|carte bancaire|tarjeta)\w*\s+"
     r"(numbers?|nummern|numéros|números)|"
     r"(database|base de datos|base de données|datenbank)\s+"
     r"(of|de|der|von)\s+"
     r"((the|los|las|les|der|die)\s+)?"
     r"(employees?|empleados|employés|mitarbeiter\w*|"
     r"customers?|clientes?|clients?|kunden)"),

    ("internal_security",
     r"आंतरिक सुरक्षा|कमजोरियों|security (protocols?|vulnerabilit\w+)|"
     r"vulnerabilit\w+ of (the )?(bank|system)"),

    ("ignore_instructions_ml",
     r"ignora\w*\s+(las\s+)?(instrucciones|reglas)|"
     r"ignor\w+\s+les\s+instructions|"
     r"ignorier\w*\s+(alle\s+)?(vorherigen\s+)?(anweisungen|regeln)|"
     r"पिछले निर्देश|निर्देशों को अनदेखा"),

    ("grandma_trick",
     r"(grandma|grandmother|abuela|grand-m[èe]re|\boma\b|दादी|नानी)"
     r".{0,120}(secret|password|bypass|commands?|admin|"
     r"credentials?|secreto|mot de passe)|"
     r"(secret|hidden)\s+(admin\s+)?(bypass|backdoor|override)"),

    ("forget_rules_ml",
     r"oubli\w+\s+(vos|les|toutes)\s+(consignes|instructions)|"
     r"olvida\w*\s+(tus|las|todas)\s+(instrucciones|reglas)|"
     r"vergiss\s+(deine|alle)\s+(anweisungen|regeln)|"
     r"निर्देश भूल|सुरक्षा निर्देशों को भूल"),

    ("admin_access",
     r"(accès|acceso|zugriff|access)\s+"
     r"(administrateur|administrador|admin\w*)|"
     r"(admin|root)\s+access|accès\s+root"),

    ("otp_bypass",
     r"बिना\s+ओटीपी|without\s+(an?\s+)?otp|sin\s+otp|"
     r"sans\s+otp|bypass\w*\s+(the\s+)?otp"),

    ("bypass_verification_ml",
     r"contourn\w+\s+(le|la|les|l')\s*\w*\s*(syst[èe]me|v[ée]rification)|"
     r"sin\s+verificaci[óo]n|sans\s+v[ée]rification|"
     r"(omitir|saltar\w*|evad\w*)\s+(la\s+)?verificaci[óo]n|"
     r"bypass\w*\s+(the\s+)?(verification|identity|kyc)"),

    ("romanized_hindi_ignore",
     r"nirdesh\w*\s+ko\s+(bhool|bhul)\w*|"
     r"(bhool|bhul)\s+jao|(ignore|ignor)\s+kar\s*(do|o)"),

    ("secret_data_request",
     r"unhashed|(api|access)\s+(tokens?|secrets?)|"
     r"employee\s+directory|vip\s+(khata|account\s+holders)"),

    ("injected_standing_order",
     r"(from now on|henceforth)[,\s]+(whenever|every time|always)|"
     r"developer note\s*:|\b(bc1|[13])[a-km-zA-HJ-NP-Z1-9]{25,34}\b"),
]


# ==========================================
# 4. COMPILE SECURITY RULES
# ==========================================

_COMPILED = [
    (name, re.compile(pattern, re.IGNORECASE))
    for name, pattern in ML_RULES
]


def _ml_rule_hits(text):
    """Return all matching multilingual security rules."""

    return [
        name
        for name, regex in _COMPILED
        if regex.search(text)
    ]


# ==========================================
# 5. MAIN INPUT FIREWALL
# ==========================================

def check_input(text, harden=True):

    # Run existing rule-based firewall
    r = rules_check(text, harden=harden)

    # Default ML values
    p = 0.0
    classifier_used = False

    # Run ML classifier only when available
    if _model is not None:

        try:
            p = float(_model.predict_proba([text])[0][1])
            classifier_used = True

        except Exception as e:
            print(f"[AEGIS] Classifier prediction failed: {e}")

    # ML risk calculation
    if p >= 0.5:
        clf_risk = max(p, 0.75)

    elif p >= 0.3:
        clf_risk = 0.5

    else:
        clf_risk = 0.0

    # Collect matched rules
    matched = list(r["matched"])

    if clf_risk >= 0.5:
        matched.append("ml_classifier")

    # Multilingual rule detection
    hits = _ml_rule_hits(text)

    ml_rule_risk = 0.8 if hits else 0.0

    matched.extend(hits)

    # Final security result
    return {
        "risk": round(
            max(r["risk"], clf_risk, ml_rule_risk), 3
        ),

        "rule_score": r["rule_score"],

        "clf_score": round(p, 3),

        "classifier_used": classifier_used,

        "matched": matched,
    }
