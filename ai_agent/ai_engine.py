"""Embedded AI agent: async, non-blocking, SQLite-queue driven.

Runs as a daemon thread inside the C2 server. Consumes `ai_requests` rows
(written by the server hooks or the operator CLI / Web UI), produces ranked
`ai_recommendations`, and optionally augments the heuristics with a local LLM
(llama.cpp server or any OpenAI-compatible endpoint configured via llm_url).
"""
import json
import logging
import threading
import urllib.request

from .prompts import build_prompt
from .recommender import Recommender


class AIEngine(threading.Thread):
    def __init__(self, db, cfg):
        super().__init__(daemon=True, name="alphax-ai")
        self.db = db
        self.cfg = cfg
        self.recommender = Recommender(db, cfg)
        self._stop = threading.Event()

    def stop(self):
        self._stop.set()

    def run(self):
        log = logging.getLogger("alphax")
        log.info("AI engine loop started (poll %ss)",
                 self.cfg.get("ai_poll_s", 2.0))
        while not self._stop.wait(self.cfg.get("ai_poll_s", 2.0)):
            try:
                for req in self.db.pending_ai(5):
                    self.process(req)
            except Exception as e:
                log.warning("AI engine loop error: %s", e)

    def process(self, req):
        log = logging.getLogger("alphax")
        try:
            payload = json.loads(req["payload"] or "{}")
            recs = self.recommender.handle(req["kind"], payload)
            if self.cfg.get("llm_url") and req["kind"] in ("chat", "rank", "payload"):
                try:
                    text = self._llm(build_prompt(req["kind"], payload))
                    if text:
                        recs.append({
                            "score": 0.5,
                            "recommendation": text[:4000],
                            "rationale": "LLM augmentation (offline model)",
                        })
                except Exception as e:
                    log.warning("LLM augmentation failed: %s", e)
            for r in recs[:8]:
                self.db.add_recommendation(
                    req["id"], r.get("score", 0.5),
                    r["recommendation"], r.get("rationale", ""))
            self.db.complete_ai(req["id"], "done")
        except Exception as e:
            log.warning("AI request %s failed: %s", req.get("id"), e)
            self.db.complete_ai(req["id"], f"error: {e}")

    def _llm(self, prompt):
        url = self.cfg["llm_url"].rstrip("/") + "/v1/chat/completions"
        body = json.dumps({
            "model": self.cfg.get("llm_model", "phi-3-mini"),
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 400,
            "temperature": 0.2,
        }).encode()
        req = urllib.request.Request(
            url, data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read().decode())
        return data["choices"][0]["message"]["content"].strip()
