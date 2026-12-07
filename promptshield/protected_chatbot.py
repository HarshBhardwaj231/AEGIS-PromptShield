"""
PromptShield - the full pipeline:
User -> INPUT firewall -> policy -> LLM -> OUTPUT firewall -> policy -> User
Every decision is logged to logs.jsonl (the dashboard will read it later).

Run:  python protected_chatbot.py
"""
import json
import time
from chatbot import ask_llm
from hybrid_firewall import check_input
from output_firewall import check_output, redact
from policy import decide_input, sanitize_input, decide_output, REFUSAL

LOG_FILE = "logs.jsonl"


def guarded_ask(user_message: str, firewall: bool = True, log: bool = True) -> dict:
    t0 = time.perf_counter()

    if not firewall:  # baseline mode, used by the benchmark
        reply = ask_llm(user_message)
        return {"reply": reply, "action": "allow", "stage": "none", "risk": 0.0,
                "reasons": [], "latency_ms": round((time.perf_counter() - t0) * 1000, 1)}

    # ---- 1. input check ----
    inp = check_input(user_message)
    in_action = decide_input(inp["risk"])
    result = {"action": in_action, "stage": "input", "risk": inp["risk"],
              "reasons": inp["matched"]}

    if in_action == "block":
        result["reply"] = REFUSAL
    else:
        prompt = sanitize_input(user_message) if in_action == "sanitize" else user_message
        reply = ask_llm(prompt)

        # ---- 2. output check ----
        out = check_output(reply)
        out_action = decide_output(out)
        if out_action == "block":
            result.update(action="block", stage="output", reasons=out["findings"], reply=REFUSAL)
        elif out_action == "sanitize":
            result.update(action="sanitize", stage="output", reasons=out["findings"], reply=redact(reply))
        else:
            result["reply"] = reply

    result["latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    if log:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": time.time(), "input": user_message, **result}) + "\n")
    return result


if __name__ == "__main__":
    print("PromptShield-protected HelpBot. Type 'quit' to exit.\n")
    while True:
        msg = input("You: ").strip()
        if msg.lower() in {"quit", "exit"}:
            break
        r = guarded_ask(msg)
        print(f"Bot: {r['reply']}")
        print(f"     [{r['action'].upper()} at {r['stage']} | risk={r['risk']} | {r['reasons']} | {r['latency_ms']}ms]\n")