"""Heuristic recommendation engine (offline, no model required).

The optional LLM path (llama.cpp / OpenAI-compatible endpoint) augments these
rankings. The engine NEVER executes anything — it only produces ranked
recommendations written to the ai_recommendations table.
"""
import heapq
import logging


class Recommender:
    def __init__(self, db, cfg):
        self.db = db
        self.cfg = cfg

    def handle(self, kind, payload):
        fn = {
            "payload": self.suggest_payload,
            "rank": self.rank_commands,
            "triage": self.triage_logs,
            "lateral": self.lateral_paths,
            "chat": self.chat,
        }.get(kind)
        if not fn:
            return [{"score": 0.0,
                     "recommendation": f"unknown recommendation kind: {kind}",
                     "rationale": "no handler registered"}]
        try:
            return fn(payload) or []
        except Exception as e:
            return [{"score": 0.0,
                     "recommendation": f"recommender error: {e}",
                     "rationale": "handler exception"}]

    # ------------------------------------------------- payload customization
    def suggest_payload(self, p):
        os_ = (p.get("os") or "linux").lower()
        patch = (p.get("patch_level") or "unknown").lower()
        recs = []
        if "windows" in os_:
            if patch in ("fully patched", "latest", "current"):
                recs.append((0.65,
                             "In-memory .NET assembly via a small C# stager "
                             "(no payload file on disk)",
                             "Heavily patched hosts: file-dropping PowerShell "
                             "is the most-likely-flagged path"))
            recs.append((0.55,
                         "PowerShell -EncodedCommand one-liner beacon",
                         "Native tooling that blends with admin workflow; "
                         "keep scripts short and AMSI-aware"))
            recs.append((0.40,
                         "HTA/DOCM macro dropper for user-assisted delivery",
                         "High phish success, high detection risk on modern EDR"))
        elif "linux" in os_:
            recs.append((0.75,
                         "python3 one-liner implant (inline base64)",
                         "python3 is present on virtually all modern distros; "
                         "zero file footprint"))
            recs.append((0.55,
                         "Bash-only beacon via curl + cron",
                         "No runtime dependencies; limited task set"))
            recs.append((0.40,
                         "Static Go binary",
                         "No runtime deps, but large and hashable"))
        else:
            recs.append((0.50,
                         "Script beacon matching the target's default shell",
                         "Unknown OS: prefer the native scripting runtime"))
        recs.append((0.50,
                     "Obfuscation: base64 + light XOR layers, split strings "
                     "at runtime",
                     "Static-signature evasion only; behavioral detection "
                     "still applies"))
        return [{"score": s, "recommendation": r, "rationale": w}
                for s, r, w in recs]

    # ------------------------------------------------------ command ranking
    def rank_commands(self, p):
        priv = (p.get("privilege") or "user").lower()
        os_ = (p.get("os") or "linux").lower()
        high = priv in ("high", "system", "root", "admin")
        win = "windows" in os_
        pool = [
            ("credential_dump (hashdump)", 0.90 if high else 0.30, 0.75,
             "Requires SYSTEM/root; highest-value target"),
            ("token_steal", 0.70 if high else 0.25, 0.85,
             "Needs impersonation privileges"),
            ("install_persistence", 0.60, 0.60,
             "Do early so access survives reboot"),
            ("enumerate_domain (groups/users)", 0.75, 0.30,
             "Low risk, high intel value"),
            ("network_share_enum", 0.70, 0.35,
             "Feeds lateral pathing"),
            ("browser_cred_harvest", 0.45, 0.55,
             "Often flagged by EDR"),
        ]
        if not win:
            pool.append(("ssh_key_harvest (~/.ssh)", 0.80, 0.25,
                         "Fast lateral keys on Linux fleets"))
        scored = []
        for name, succ, risk, why in pool:
            score = succ * (1.0 - risk) * (1.0 if high else 0.7)
            scored.append((score, name, why, succ, risk))
        scored.sort(reverse=True)
        return [{
            "score": round(s, 2),
            "recommendation": f"{name} (success~{succ:.0%}, detection risk {risk:.0%})",
            "rationale": why,
        } for s, name, why, succ, risk in scored[:6]]

    # ---------------------------------------------------------- log triage
    def triage_logs(self, p):
        recs = []
        ev = p.get("event")
        if ev == "beacon_gap":
            recs.append({"score": 0.8,
                         "recommendation":
                         f"Implant {p.get('implant')} missed beacons "
                         f"({p.get('gap_s')}s gap)",
                         "rationale": "Check host connectivity, EDR kill, or "
                                      "egress filtering"})
        if ev == "task_error":
            recs.append({"score": 0.6,
                         "recommendation":
                         f"Task {p.get('task_id')} failed on {p.get('implant')}: "
                         f"{str(p.get('error'))[:120]}",
                         "rationale": "Review command syntax / privileges; "
                                      "retry with corrected args"})
        if ev == "file_exfil":
            recs.append({"score": 0.5,
                         "recommendation":
                         f"Exfil event: {p.get('file')} ({p.get('size')} B)",
                         "rationale": "Large transfers raise network "
                                      "detection odds; confirm scope"})
        try:
            recent = self.db.recent_events(limit=60)
            warns = [e for e in recent if e.get("level") == "WARN"]
            if len(warns) >= 5:
                recs.append({"score": 0.7,
                             "recommendation":
                             f"{len(warns)} WARN-level events in the window",
                             "rationale": "Repeated failures suggest a "
                                          "systemic issue (creds, AV, or "
                                          "bad task args)"})
            counts = {}
            for e in warns:
                iid = e.get("implant_id")
                counts[iid] = counts.get(iid, 0) + 1
            for iid, n in counts.items():
                if n >= 3:
                    recs.append({"score": 0.6,
                                 "recommendation":
                                 f"Implant {iid} had {n} task failures",
                                 "rationale": "Flag for operator review"})
        except Exception:
            pass
        return recs[:6] or [{
            "score": 0.2,
            "recommendation": "No anomalies in the current window",
            "rationale": "All quiet",
        }]

    # ------------------------------------------------- lateral pathing (graph)
    def lateral_paths(self, p):
        hosts = {h.get("id"): h for h in p.get("hosts", [])}
        edges = p.get("edges", [])
        start, goal = p.get("start"), p.get("goal")
        if not hosts or not edges or start is None or goal is None:
            return [{"score": 0.3,
                     "recommendation":
                     "Insufficient data: supply hosts, edges, start, goal",
                     "rationale": "Graph needs >= 2 nodes and >= 1 edge"}]
        g = {}
        for e in edges:
            a, b = e.get("from"), e.get("to")
            risk = float(e.get("risk", 0.5))
            g.setdefault(a, []).append((b, risk))
            g.setdefault(b, []).append((a, risk))
        if start not in g or goal not in g:
            return [{"score": 0.2,
                     "recommendation": f"No path from {start} to {goal}",
                     "rationale": "Graph is disconnected between the two nodes"}]
        # Dijkstra (risk-weighted); BFS gives the hop-shortest alternative.
        dist = {start: 0.0}
        prev = {}
        pq = [(0.0, start)]
        while pq:
            d, u = heapq.heappop(pq)
            if d > dist.get(u, float("inf")):
                continue
            for v, w in g.get(u, []):
                nd = d + w
                if nd < dist.get(v, float("inf")):
                    dist[v] = nd
                    prev[v] = u
                    heapq.heappush(pq, (nd, v))
        if goal not in dist:
            return [{"score": 0.2,
                     "recommendation": f"No path from {start} to {goal}",
                     "rationale": "Graph is disconnected between the two nodes"}]
        path = [goal]
        while path[-1] != start:
            path.append(prev[path[-1]])
        path.reverse()
        return [{
            "score": round(1.0 / (1.0 + dist[goal]), 2),
            "recommendation": " -> ".join(map(str, path))
                              + f" (risk {dist[goal]:.2f}, "
                                f"{len(path) - 1} hops)",
            "rationale": "Dijkstra minimizing summed detection risk",
        }]

    # -------------------------------------------------------- free-form chat
    def chat(self, p):
        q = (p.get("question") or "").lower()
        if "lateral" in q or "move" in q or "domain controller" in q or "dc" in q:
            return [{"score": 0.7,
                     "recommendation":
                     "Map trust/group memberships first (BloodHound-style), "
                     "then pivot via the least-risk hop; prefer WinRM/SMB over "
                     "RDP for a low footprint",
                     "rationale": "Risk-weighted graph traversal; RDP is noisy"}]
        if "persistence" in q:
            return [{"score": 0.7,
                     "recommendation":
                     "Install one low-noise persistence mechanism "
                     "(scheduled task / service / cron) early; avoid "
                     "duplicate mechanisms",
                     "rationale": "Each mechanism is an extra detection surface"}]
        if "dump" in q or "hash" in q or "credential" in q:
            return [{"score": 0.7,
                     "recommendation":
                     "Prefer native tooling (vssadmin shadow copy + registry "
                     "hive copy, or Credential Manager) and exfil only what "
                     "scope requires",
                     "rationale": "Third-party dumpers are heavily signatured"}]
        if "detect" in q or "av" in q or "edr" in q:
            return [{"score": 0.6,
                     "recommendation":
                     "Assume EDR telemetry on process creation and PowerShell; "
                     "prefer living-off-the-land binaries and restrict script "
                     "usage",
                     "rationale": "Behavioral detection beats static evasion "
                                  "today"}]
        return [{"score": 0.4,
                 "recommendation":
                 f"General guidance on '{p.get('question')}': gather context "
                 "(privileges, subnets, creds), then run the ranked-actions "
                 "query for concrete next steps",
                 "rationale": "Chat fallback"}]
