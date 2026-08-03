#!/usr/bin/env python3
"""Generate AlphaX C2 PKI: CA, server cert, and per-implant client certs.

Usage:
  python tools/gen_certs.py                     # CA + server + one client
  python tools/gen_certs.py --client winbox-01  # extra client cert (CN=winbox-01)
  python tools/gen_certs.py --list              # list client identities
"""
import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_ca(certs_dir):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    ca_path = os.path.join(certs_dir, "ca.pem")
    key_path = os.path.join(certs_dir, "ca.key")
    if not (os.path.exists(ca_path) and os.path.exists(key_path)):
        return None, None
    with open(ca_path, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    with open(key_path, "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)
    return ca_cert, ca_key


def main():
    ap = argparse.ArgumentParser(description="AlphaX C2 PKI tool")
    ap.add_argument("--certs-dir", default=os.path.join(ROOT, "certs"))
    ap.add_argument("--client", default=None,
                    help="CN for a new client cert (implant identity)")
    ap.add_argument("--list", action="store_true",
                    help="list existing client identities")
    args = ap.parse_args()

    sys.path.insert(0, ROOT)
    from server import certs as certmod

    os.makedirs(args.certs_dir, exist_ok=True)
    ca_cert, ca_key = _load_ca(args.certs_dir)
    if ca_cert is None:
        ca_cert, ca_key = certmod.gen_ca(args.certs_dir)
        certmod.gen_server(args.certs_dir, ca_cert, ca_key)
        print(f"[+] Generated CA + server cert in {args.certs_dir}")
    else:
        if not os.path.exists(os.path.join(args.certs_dir, "server.pem")):
            certmod.gen_server(args.certs_dir, ca_cert, ca_key)
            print("[+] Generated server cert")

    if args.list:
        d = os.path.join(args.certs_dir, "clients")
        if os.path.isdir(d):
            for f in sorted(os.listdir(d)):
                if f.endswith(".pem"):
                    print(f[:-4])
        return

    cn = certmod.gen_client(args.certs_dir, ca_cert, ca_key, cn=args.client)
    print(f"[+] Client identity (CN): {cn}")
    print(f"    cert: {os.path.join(args.certs_dir, 'clients', cn + '.pem')}")
    print(f"    key : {os.path.join(args.certs_dir, 'clients', cn + '.key')}")
    print("    -> set client_cert/client_key in config/implant.json")


if __name__ == "__main__":
    main()
