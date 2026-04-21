"""
TLS Certificate Generator for Secured Remote Desktop Controller
================================================================

Generates a self-signed PKI (Public Key Infrastructure):
  1. CA certificate + private key  (4096-bit RSA)
  2. Server certificate + private key  (2048-bit RSA, signed by CA)

The CA certificate (ca.crt) must be distributed to clients for
server identity verification (certificate pinning).

Usage:
    python generate_certs.py [server_ip]

    Examples:
        python generate_certs.py                # localhost only
        python generate_certs.py 192.168.1.100  # add custom IP to SAN
"""

import os
import sys
import ipaddress
import datetime

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def generate_certificates(
    output_dir: str = "certs", server_ip: str = "127.0.0.1"
) -> None:
    """
    Generate a complete TLS certificate chain.

    Creates:
        certs/ca.crt      — Certificate Authority certificate
        certs/ca.key       — CA private key (keep secure!)
        certs/server.crt   — Server certificate (signed by CA)
        certs/server.key   — Server private key (keep secure!)
    """
    os.makedirs(output_dir, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)

    # ---- Generate CA Key Pair (4096-bit RSA) ----
    print("🔑 Generating CA key pair (RSA-4096)...")
    ca_key = rsa.generate_private_key(
        public_exponent=65537, key_size=4096
    )

    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(
                NameOID.ORGANIZATION_NAME, "Secured RDC"
            ),
            x509.NameAttribute(
                NameOID.COMMON_NAME,
                "Secured RDC Certificate Authority",
            ),
        ]
    )

    # ---- Generate CA Certificate (self-signed, 10 years) ----
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    # ---- Generate Server Key Pair (2048-bit RSA) ----
    print("🔑 Generating server key pair (RSA-2048)...")
    server_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048
    )

    server_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(
                NameOID.ORGANIZATION_NAME, "Secured RDC"
            ),
            x509.NameAttribute(
                NameOID.COMMON_NAME, "Secured RDC Server"
            ),
        ]
    )

    # Subject Alternative Names (SAN) — required for modern TLS
    san_list = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
    ]

    # Add the user-specified server IP
    try:
        ip = ipaddress.IPv4Address(server_ip)
        if ip != ipaddress.IPv4Address("127.0.0.1"):
            san_list.append(x509.IPAddress(ip))
    except ipaddress.AddressValueError:
        print(f"⚠️  Invalid IP '{server_ip}', skipping SAN entry")

    # ---- Generate Server Certificate (signed by CA, 1 year) ----
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    # ---- Save Certificates and Keys ----
    _save_cert(ca_cert, os.path.join(output_dir, "ca.crt"))
    _save_key(ca_key, os.path.join(output_dir, "ca.key"))
    _save_cert(server_cert, os.path.join(output_dir, "server.crt"))
    _save_key(server_key, os.path.join(output_dir, "server.key"))

    print()
    print("✅ Certificates generated successfully!")
    print(f"   📁 Output directory: {output_dir}/")
    print(f"   📄 ca.crt      — CA certificate (copy to client)")
    print(f"   🔑 ca.key      — CA private key (keep secure!)")
    print(f"   📄 server.crt  — Server certificate")
    print(f"   🔑 server.key  — Server private key (keep secure!)")
    print()
    print("   📡 Server certificate SANs:")
    for san in san_list:
        print(f"      • {san.value}")
    print()
    print("   ⚠️  Copy ca.crt to the client machine for TLS verification.")
    print(
        "   ⚠️  NEVER share .key files — they contain private keys!"
    )


def _save_cert(cert, path):
    """Save a certificate in PEM format."""
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def _save_key(key, path):
    """Save a private key in PEM format (unencrypted)."""
    with open(path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )


if __name__ == "__main__":
    ip = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    generate_certificates(server_ip=ip)
