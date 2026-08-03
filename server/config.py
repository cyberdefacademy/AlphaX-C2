"""Configuration loading with sane defaults.

All paths are resolved relative to the project root (the directory that
contains server/, implants/, config/, ...). `main.py` and `operator_cli.py`
chdir to the project root before touching anything else.
"""
import json
import os

DEFAULTS = {
    # --- network ---
    "host": "0.0.0.0",
    "port": 8443,
    # --- directories (relative to project root) ---
    "data_dir": "storage",
    "log_dir": "logs",
    "certs_dir": "certs",
    # --- beaconing ---
    "beacon_default_ms": 5000,
    "beacon_min_ms": 1000,
    "beacon_max_ms": 86400000,          # 24h
    "jwt_ttl_s": 120,                   # short-lived tokens, rotated per beacon
    "task_timeout_s": 300,
    # --- SOCKS5 pivot ---
    "socks_listen": "127.0.0.1:1080",
    "socks_implant": None,              # set via operator CLI
    # --- logging / SIEM ---
    "log_level": "INFO",
    "scrub_logs": True,            # strip internal IPs/hostnames from logs
    "siem_url": None,                   # optional HTTP(S) log sink
    "siem_syslog": None,                # optional ("host", port) tuple
    # --- embedded AI agent ---
    "ai_enabled": True,
    "ai_poll_s": 2.0,
    "llm_url": None,                    # optional OpenAI-compatible llama.cpp endpoint
    "llm_model": "phi-3-mini",
    # --- transfer limits ---
    "max_exfil_mb": 100,
    "chunk_size": 524288,               # 512 KiB per transfer chunk
}

def load(path=None):
    cfg = dict(DEFAULTS)
    if path and os.path.exists(path):
        with open(path) as f:
            cfg.update(json.load(f))
    cfg["_path"] = path
    return cfg

def save(cfg):
    path = cfg.get("_path")
    if not path:
        return
    data = {k: v for k, v in cfg.items() if not k.startswith("_")}
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)
