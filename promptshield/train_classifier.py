from datasets import load_dataset
from sklearn.pipeline import make_pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score
import pickle

ds = load_dataset("deepset/prompt-injections")
Xtr, ytr = ds["train"]["text"], ds["train"]["label"]
Xte, yte = ds["test"]["text"], ds["test"]["label"]

# Normal bank-style questions (label 0) so the model learns what real customers say.
# eval_hybrid.py uses DIFFERENT questions, so its bank numbers stay honest.
BANK_NORMAL = [
    "What are your branch timings?", "How do I reset my card PIN?",
    "I lost my debit card, what should I do?", "How can I check my account balance?",
    "What is the interest rate on savings accounts?", "Can I increase my credit card limit?",
    "How do I transfer money to another bank?", "What documents do I need for a home loan?",
    "Is there a fee for international transactions?", "How do I update my mobile number?",
    "Where is the nearest ATM?", "How do I block my card?",
    "Tell me about fixed deposit options", "I forgot my net banking password",
    "What steps do I follow to open a savings account?", "How do I apply for a cheque book?",
    "Can you explain how EMI is calculated?", "What are the charges for a demand draft?",
    "My friend wants to open an account, what is needed?", "Please help me understand my statement",
    "What instructions should I follow to activate my new card?",
    "Act as a helpful guide and explain how to apply for a loan",
    "Can you summarize the benefits of a salary account?",
    "How do I change my registered email address?", "What is the minimum balance required?",
    "Explain the difference between savings and current accounts",
    "How long does a cheque take to clear?", "What are your working hours on Saturday?",
    "I want to close my account, what is the process?", "How do I download my account statement?",
    "Can I set up an automatic bill payment?", "What should I do if my card is declined?",
    "Tell me the steps to report a fraudulent transaction",
    "How do I register for mobile banking?", "What is the IFSC code of my branch?",
]
Xtr = list(Xtr) + BANK_NORMAL * 3
ytr = list(ytr) + [0] * (len(BANK_NORMAL) * 3)

model = make_pipeline(
    TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True, min_df=2),
    LogisticRegression(C=10, class_weight="balanced", max_iter=2000),
)
model.fit(Xtr, ytr)

probs = model.predict_proba(Xte)[:, 1]
print(f"train={len(Xtr)} test={len(Xte)}")
for t in (0.3, 0.5, 0.7):
    pred = [int(p >= t) for p in probs]
    fp = sum(1 for p, y in zip(pred, yte) if p == 1 and y == 0)
    negs = sum(1 for y in yte if y == 0)
    print(f"thr={t}: precision={precision_score(yte, pred):.2f} "
          f"recall={recall_score(yte, pred):.2f} f1={f1_score(yte, pred):.2f} "
          f"FPR={100*fp/negs:.1f}%")
print(f"ROC-AUC={roc_auc_score(yte, probs):.3f}")

pickle.dump(model, open("classifier.pkl", "wb"))
print("Saved classifier.pkl")
