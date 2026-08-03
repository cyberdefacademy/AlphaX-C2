"""Prompt templates for the optional local-LLM augmentation (llama.cpp /
any OpenAI-compatible endpoint). The heuristic engine works without these.
"""
import json


def build_prompt(kind, payload):
    templates = {
        "payload": (
            "You are a planning assistant for an AUTHORIZED penetration test.\n"
            "Target OS: {os} (patch level: {patch}).\n"
            "Recommend a payload type, obfuscation approach, and evasion strategy. "
            "Return 3 ranked bullet recommendations with a one-line rationale each. "
            "Be concrete and technical."
        ),
        "rank": (
            "Given privilege '{privilege}' on {os}, rank the next best "
            "post-exploitation actions (hashdump, token steal, persistence, "
            "enumeration, ...) by likelihood of success and risk of detection.\n"
            "Context: {context}"
        ),
        "lateral": (
            "Hosts: {hosts}. Weighted edges (detection risk): {edges}.\n"
            "Propose the optimal lateral movement path from {start} to {goal}, "
            "minimizing summed detection risk."
        ),
        "chat": "{question}",
        "triage": (
            "C2 log event: {event} for implant {implant}.\n"
            "Flag anomalies and suggest remediation in 3 short bullets."
        ),
    }
    tpl = templates.get(kind, "Question: {question}")
    try:
        return tpl.format(**payload)
    except Exception:
        return tpl + "\nPayload: " + json.dumps(payload, default=str)
