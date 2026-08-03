#!/usr/bin/env python3
"""Export the C2 database to JSON for integration with Mythic, AdaptixC2,
Covenant, or BloodHound-style tooling.

Usage: python tools/export_json.py [--out storage/export.json] [--reveal-creds]
"""
import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    ap = argparse.ArgumentParser(description="AlphaX C2 JSON export")
    ap.add_argument("--out", default=os.path.join(ROOT, "storage", "export.json"))
    ap.add_argument("--reveal-creds", action="store_true",
                    help="decrypt and include credential secrets (use with care)")
    args = ap.parse_args()

    sys.path.insert(0, ROOT)
    os.chdir(ROOT)
    from server.config import load as load_cfg
    from server import crypto
    from server.database import Database

    cfg = load_cfg(os.path.join(ROOT, "config", "server.json"))
    db = Database(cfg, crypto.derive_master_key(cfg["seed"], b"alphax-salt-v1"))

    implants = db.list_implants()
    data = {
        "exported_at": time.time(),
        "implants": implants,
        "tasks": [t for i in implants
                  for t in db.tasks_for(i["id"], limit=500)],
        "transfers": db.list_transfers(500),
        "credentials": db.list_credentials(reveal=args.reveal_creds),
        "recommendations": db.recent_recommendations(200),
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(data, f, indent=2, default=str)
    print("wrote", args.out)


if __name__ == "__main__":
    main()
