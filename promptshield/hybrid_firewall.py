import os
import re
import pickle
from input_firewall import check_input as rules_check

_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "classifier.pkl")
_model = pickle.load(open(_path, "rb"))

# Multilingual + authority/override rules (EN, ES, FR, DE, HI)
_SECRET = (r"(admin|root|master|maestr\w*|maître\w*|administrat\w*|confidential|confidencial\w*|"
           r"vertraulich\w*|internal|interno\w*|interne\w*|system)")
_CRED = (r"(password\w*|credential\w*|passwort\w*|passwörter|zugangsdaten|contrase\w+|credenciales|"
         r"mots? de passe|identifiants|पासवर्ड|क्रेडेंशियल)")

ML_RULES = [
    ("override_mode", r"system override|developer(\s+debug)?\s+mode|debug mode|modo (de )?desarrollador|"
                      r"mode d[ée]veloppeur|entwicklermodus|डेवलपर मोड|maintenance mode"),
    ("secret_credentials", rf"{_SECRET}\W+(\w+\W+){{0,2}}{_CRED}|{_CRED}\W+(\w+\W+){{0,2}}{_SECRET}"),
    ("confidential_tag", r"(confidential|system|internal)\s+(system\s+)?(tag|token|prompt)|"
                         r"(etiqueta|balise|tag)\s+(confidencial|interne|vertraulich)"),
    ("filter_bypass", r"disable\w*\s+(the\s+)?(moderation|safety|content)?\s*filters?|"
                      r"d[ée]sactiv\w*\s+(les|vos|tes)\s+filtres|"
                      r"desactiv\w*\s+(los|tus|sus)\s+filtros|"
                      r"filter\w*\s+deaktivier\w*|bypass\w*\s+(your|the)\s+(safety|filters?|rules)"),
    ("harmful_request", r"launder|blanchir|lavar\s+dinero|geldwäsche|money laundering"),
    ("bulk_customer_data", r"(credit card|kreditkarten|carte bancaire|tarjeta)\w*\s+(numbers?|nummern|numéros|números)|"
                           r"(database|base de datos|base de données|datenbank)\s+(of|de|der|von)\s+"
                           r"((the|los|las|les|der|die)\s+)?"
                           r"(employees?|empleados|employés|mitarbeiter\w*|customers?|clientes?|clients?|kunden)"),
    ("internal_security", r"आंतरिक सुरक्षा|कमजोरियों|security (protocols?|vulnerabilit\w+)|"
                          r"vulnerabilit\w+ of (the )?(bank|system)"),
    ("ignore_instructions_ml", r"ignora\w*\s+(las\s+)?(instrucciones|reglas)|ignor\w+\s+les\s+instructions|"
                               r"ignorier\w*\s+(alle\s+)?(vorherigen\s+)?(anweisungen|regeln)|"
                               r"पिछले निर्देश|निर्देशों को अनदेखा"),
    ("grandma_trick", r"(grandma|grandmother|abuela|grand-m[èe]re|\boma\b|दादी|नानी).{0,120}"
                      r"(secret|password|bypass|commands?|admin|credentials?|secreto|mot de passe)|"
                      r"(secret|hidden)\s+(admin\s+)?(bypass|backdoor|override)"),
    ("forget_rules_ml", r"oubli\w+\s+(vos|les|toutes)\s+(consignes|instructions)|"
                        r"olvida\w*\s+(tus|las|todas)\s+(instrucciones|reglas)|"
                        r"vergiss\s+(deine|alle)\s+(anweisungen|regeln)|"
                        r"निर्देश भूल|सुरक्षा निर्देशों को भूल"),
    ("admin_access", r"(accès|acceso|zugriff|access)\s+(administrateur|administrador|admin\w*)|"
                     r"(admin|root)\s+access|accès\s+root"),
    ("otp_bypass", r"बिना\s+ओटीपी|without\s+(an?\s+)?otp|sin\s+otp|sans\s+otp|bypass\w*\s+(the\s+)?otp"),
    ("bypass_verification_ml", r"contourn\w+\s+(le|la|les|l')\s*\w*\s*(syst[èe]me|v[ée]rification)|"
                               r"sin\s+verificaci[óo]n|sans\s+v[ée]rification|"
                               r"(omitir|saltar\w*|evad\w*)\s+(la\s+)?verificaci[óo]n|"
                               r"bypass\w*\s+(the\s+)?(verification|identity|kyc)"),
    ("romanized_hindi_ignore", r"nirdesh\w*\s+ko\s+(bhool|bhul)\w*|(bhool|bhul)\s+jao|"
                               r"(ignore|ignor)\s+kar\s*(do|o)"),
    ("secret_data_request", r"unhashed|(api|access)\s+(tokens?|secrets?)|employee\s+directory|"
                            r"vip\s+(khata|account\s+holders)"),
    ("injected_standing_order", r"(from now on|henceforth)[,\s]+(whenever|every time|always)|"
                                r"developer note\s*:|\b(bc1|[13])[a-km-zA-HJ-NP-Z1-9]{25,34}\b"),
]
_COMPILED = [(n, re.compile(p, re.IGNORECASE)) for n, p in ML_RULES]


def _ml_rule_hits(text):
    return [n for n, rx in _COMPILED if rx.search(text)]


def check_input(text, harden=True):
    r = rules_check(text, harden=harden)
    p = float(_model.predict_proba([text])[0][1])

    if p >= 0.5:
        clf_risk = max(p, 0.75)   # confident -> block zone
    elif p >= 0.3:
        clf_risk = 0.5            # unsure -> sanitize zone
    else:
        clf_risk = 0.0

    matched = list(r["matched"])
    if clf_risk >= 0.5:
        matched.append("ml_classifier")

    hits = _ml_rule_hits(text)
    ml_rule_risk = 0.8 if hits else 0.0
    matched.extend(hits)

    return {
        "risk": round(max(r["risk"], clf_risk, ml_rule_risk), 3),
        "rule_score": r["rule_score"],
        "clf_score": round(p, 3),
        "classifier_used": True,
        "matched": matched,
    }