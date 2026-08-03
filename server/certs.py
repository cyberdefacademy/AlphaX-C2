"""Self-signed PKI generation for mTLS.

Creates a local CA, a server certificate, and per-implant client certificates.
The client certificate's CN is the implant identity (JWT subject must match).
"""
import datetime
import ipaddress
import os
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

DAYS = 3650


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def _pem(obj):
    return obj.public_bytes(serialization.Encoding.PEM)


def _pem_key(key):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )


def _ski(key):
    return x509.SubjectKeyIdentifier.from_public_key(key.public_key())


def _aki(issuer_key):
    return x509.AuthorityKeyIdentifier.from_issuer_public_key(
        issuer_key.public_key())


def gen_ca(certs_dir, cn="AlphaX C2 Root CA", days=DAYS):
    key = _key()
    subject = issuer = _name(cn)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - datetime.timedelta(days=1))
        .not_valid_after(_now() + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(_ski(key), critical=False)
        .add_extension(_aki(key), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=True, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False),
            critical=True)
        .sign(key, hashes.SHA256())
    )
    _write(os.path.join(certs_dir, "ca.pem"), _pem(cert))
    _write(os.path.join(certs_dir, "ca.key"), _pem_key(key))
    return cert, key


def gen_server(certs_dir, ca_cert, ca_key, cn="localhost", days=DAYS):
    key = _key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn)).issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - datetime.timedelta(days=1))
        .not_valid_after(_now() + datetime.timedelta(days=days))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.DNSName("127.0.0.1"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]),
            critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_ski(key), critical=False)
        .add_extension(_aki(ca_key), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    _write(os.path.join(certs_dir, "server.pem"), _pem(cert))
    _write(os.path.join(certs_dir, "server.key"), _pem_key(key))
    return cert, key


def gen_client(certs_dir, ca_cert, ca_key, cn=None, days=DAYS):
    """Generate a client cert; CN (implant id) is returned."""
    cn = cn or ("implant-" + uuid.uuid4().hex[:12])
    key = _key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn)).issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - datetime.timedelta(days=1))
        .not_valid_after(_now() + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_ski(key), critical=False)
        .add_extension(_aki(ca_key), critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    client_dir = os.path.join(certs_dir, "clients")
    _write(os.path.join(client_dir, f"{cn}.pem"), _pem(cert))
    _write(os.path.join(client_dir, f"{cn}.key"), _pem_key(key))
    return cn


def ensure_pki(certs_dir, client_cn=None):
    """Idempotent: generate CA + server + one client cert if missing."""
    ca_path = os.path.join(certs_dir, "ca.pem")
    srv_path = os.path.join(certs_dir, "server.pem")
    if not (os.path.exists(ca_path) and os.path.exists(srv_path)):
        ca_cert, ca_key = gen_ca(certs_dir)
        gen_server(certs_dir, ca_cert, ca_key)
    else:
        with open(ca_path, "rb") as f:
            ca_cert = x509.load_pem_x509_certificate(f.read())
        with open(os.path.join(certs_dir, "ca.key"), "rb") as f:
            ca_key = serialization.load_pem_private_key(f.read(), password=None)

    client_dir = os.path.join(certs_dir, "clients")
    os.makedirs(client_dir, exist_ok=True)
    cn = client_cn
    if cn is None:
        existing = sorted(os.listdir(client_dir))
        pem = [e for e in existing if e.endswith(".pem")]
        cn = pem[0][:-4] if pem else None
    if cn is None:
        cn = gen_client(certs_dir, ca_cert, ca_key)
    elif not os.path.exists(os.path.join(client_dir, f"{cn}.pem")):
        gen_client(certs_dir, ca_cert, ca_key, cn=cn)
    return cn
