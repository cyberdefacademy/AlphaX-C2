"""AlphaX C2 server entrypoint.

First run generates the PKI (CA + server + client cert) and a random seed
(persisted to the config file). Subsequent runs reuse them.
"""
import argparse
import asyncio
import os
import secrets
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    ap = argparse.ArgumentParser(description="AlphaX C2 server")
    ap.add_argument("--config", default=os.path.join(ROOT, "config", "server.json"))
    ap.add_argument("--host", default=None)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--seed", default=None)
    ap.add_argument("--no-ai", action="store_true")
    ap.add_argument("--gen-certs", action="store_true",
                    help="generate PKI (and a client cert) then exit")
    args = ap.parse_args()

    os.chdir(ROOT)
    sys.path.insert(0, ROOT)

    from server.config import load, save
    from server import certs

    cfg = load(args.config)
    if args.host:
        cfg["host"] = args.host
    if args.port:
        cfg["port"] = args.port
    if args.seed:
        cfg["seed"] = args.seed
    if args.no_ai:
        cfg["ai_enabled"] = False

    if not cfg.get("seed"):
        cfg["seed"] = secrets.token_hex(32)
        save(cfg)
        print("[*] Generated new server seed and saved to", args.config)

    cn = certs.ensure_pki(cfg["certs_dir"])
    if args.gen_certs:
        print("[*] PKI ready in", cfg["certs_dir"])
        print("[*] Client identity (CN):", cn)
        return

    from server.logger import setup as setup_logger
    setup_logger(cfg["log_dir"], cfg.get("log_level", "INFO"),
                 siem_url=cfg.get("siem_url"),
                 syslog_addr=tuple(cfg["siem_syslog"]) if cfg.get("siem_syslog") else None,
                 scrub=cfg.get("scrub_logs", True))

    from server.c2server import C2Server
    server = C2Server(cfg)

    try:
        asyncio.run(server.start())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
