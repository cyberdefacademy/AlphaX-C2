# Verification Report — AlphaX C2

Validated on a clean clone of this repository on Kali Linux (kernel 7.2.x,
Python 3.13) with an end-to-end loopback deployment: C2 server → Python
implant → task execution → operator CLI → Web UI.

**Verdict:** install, beaconing, task execution and the operator Web UI all
work from a clean clone. Two packaging defects were found and fixed (see
[Bugs found and fixed](#bugs-found-and-fixed)).

---

## 1. Install

```bash
git clone https://github.com/cyberdefacademy/AlphaX-C2.git
cd AlphaX-C2

python3 -m venv venv
venv/bin/pip install -r requirements.txt

# PKI + seed (first run only)
venv/bin/python server/main.py --config config/server.json --gen-certs

# Create the implant identity used by the bundled loopback implant
venv/bin/python tools/gen_certs.py --client smoke-01

# Runtime directories and implant config
mkdir -p logs storage/exfil certs/clients
cp config/implant.json.example config/implant.json    # if not already present
```

Requirements: Python 3.11+, OpenSSL on `PATH`, and loopback ports `8443`
(beacon/mTLS) and `8444` (operator UI). No database server is required —
state lives in SQLite at `storage/alphax.db`.

## 2. Configure

| File | What to change |
|------|----------------|
| `config/server.json` | bind address/port, beacon interval, AI provider, log path |
| `config/implant.json` | `server_url`, `ca_cert`, `client_cert`, `client_key`, shared seed |
| `certs/clients/<name>.pem` | per-implant client certificate; CN **is** the implant identity |

The server refuses any beacon whose client certificate CN does not match the
JWT `sub`, so certificates are the identity boundary.

## 3. Run / use

```bash
# beacon plane + embedded AI engine
venv/bin/python server/main.py --config config/server.json

# one loopback implant
venv/bin/python implants/py/python_implant.py --config config/implant.json

# operator console
venv/bin/python tools/operator_cli.py ls
venv/bin/python tools/operator_cli.py issue smoke-01 cmd_exec \
  --args '{"command":"id; uname -a; hostname"}'
venv/bin/python tools/operator_cli.py results --implant smoke-01

# operator Web UI  -> http://127.0.0.1:8444
venv/bin/python webui/app.py
```

## 4. Test evidence

```
$ bash tests/smoke_test.sh
...
8 passed, 0 failed
```

Live loopback exercise performed for this report:

| Step | Result |
|------|--------|
| Server start (mTLS on `:8443`) | OK |
| Implant check-in | `smoke-01  ACTIVE  priv=0  beacons=1` |
| Task issue (`cmd_exec`) | task id `5f609239…` created |
| Task result | `rc=0`, stdout `uid=1000(x3) … Linux X 7.2.15+kali-amd64` |
| Operator UI | `HTTP 200` on `http://127.0.0.1:8444/` |

### Screenshots

| | |
|---|---|
| ![Operator dashboard](screenshots/01-operator-dashboard.png) | ![Live task execution](screenshots/verification/02-task-exec.png) |
| Operator dashboard with a live implant | Task Builder — real `cmd_exec` issued to `ops-01`, `rc: 0`, stdout captured |
| ![AI decision support](screenshots/verification/03-ai-support.png) | ![Operator console](screenshots/verification/01-operator-console.png) |
| AI decision support — ranked recommendation with rationale | Operator console with implant list and task history |

The dashboard screenshot shows `smoke-01` from the initial smoke run; the
following three come from a fresh `ops-01` implant registered against the
server, where a real command was issued and its output returned.

## 5. Bugs found and fixed

**`tests/smoke_test.sh` failed on a clean clone.** The script assumed
`logs/`, `storage/exfil/` and `certs/clients/` already existed and that
`config/implant.json` had been created by hand, so it aborted before the first
assertion. Fixed by creating the runtime directories and seeding
`config/implant.json` from the example inside the script. Result: 8/8 pass.

## 6. Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `FileNotFoundError: storage/alphax.db` | `storage/` missing | `mkdir -p storage logs certs/clients` |
| Beacon rejected / 403 | client cert CN ≠ JWT `sub`, or cert not signed by the CA | re-run `tools/gen_certs.py --client <name>` and point `implant.json` at the new files |
| `Address already in use` on 8443/8444 | another C2 instance is running | `ss -ltnp \| grep -E '8443\|8444'` then stop it, or change the ports |
| UI unreachable from another host | by design the UI binds loopback | put a hardened reverse proxy in front; do not expose `:8444` directly |
| No AI suggestions | no LLM configured | heuristic recommender still works; set the provider in `config/server.json` for LLM output |

## 7. Update

```bash
git pull --ff-only
venv/bin/pip install -r requirements.txt      # dependency changes
venv/bin/python -m compileall server ai_agent webui tools implants/py
bash tests/smoke_test.sh
```

Regenerating PKI is **not** required on update. Existing implants keep working
as long as the CA and seed are unchanged; rotate certificates deliberately and
re-deploy implants when you do.
