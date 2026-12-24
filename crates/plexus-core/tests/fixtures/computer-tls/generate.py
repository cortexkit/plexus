#!/usr/bin/env python3
"""Generate the test-only TLS certificates in this directory.

Requires the Python `cryptography` package. Run from anywhere:
    python3 crates/plexus-core/tests/fixtures/computer-tls/generate.py

Keys are generated fresh on each run, so run this only to replace the whole set.
Only the root CA certificate for the trusted test authority (`ca.pem`) is kept;
CA private keys are never written here. The second CA never gets a `ca.pem` and
stays outside every trust list.
"""

import ipaddress
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HERE = Path(__file__).resolve().parent
NOT_BEFORE = datetime(2025, 1, 1, tzinfo=timezone.utc)
NOT_AFTER = datetime(2036, 1, 1, tzinfo=timezone.utc)


def name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CortexKit Tests"),
        ]
    )


def make_ca(cn: str, serial: int):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = name(cn)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def make_leaf(file_stem: str, cn: str, sans, serial: int, ca_key, ca_cert):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(name(cn))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    key_der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    (HERE / f"{file_stem}-key.der").write_bytes(key_der)
    (HERE / f"{file_stem}-cert.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))


def main() -> None:
    computer_key, computer_cert = make_ca("Plexus Test Computer Root CA", 0x1001)
    (HERE / "ca.pem").write_bytes(computer_cert.public_bytes(serialization.Encoding.PEM))

    localhost_sans = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]
    make_leaf("localhost", "localhost", localhost_sans, 0x1002, computer_key, computer_cert)
    make_leaf("wrong-name", "wrong.example", [x509.DNSName("wrong.example")], 0x1003, computer_key, computer_cert)

    unknown_key, unknown_cert = make_ca("Plexus Test Unknown Root CA", 0x2001)
    make_leaf("unknown", "localhost", localhost_sans, 0x2002, unknown_key, unknown_cert)


if __name__ == "__main__":
    main()
