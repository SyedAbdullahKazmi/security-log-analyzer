
from datetime import datetime, timedelta, timezone
from getpass import getpass
from ipaddress import ip_address
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


BASE_DIR = Path(__file__).resolve().parents[2]
CERT_DIR = BASE_DIR / "certs"

CA_KEY_FILE = CERT_DIR / "ca_key.pem"
CA_CERT_FILE = CERT_DIR / "ca_cert.pem"
SERVER_KEY_FILE = CERT_DIR / "server_key.pem"
SERVER_CERT_FILE = CERT_DIR / "server_cert.pem"

SERVER_IP = "192.168.18.150"


def main():
    CERT_DIR.mkdir(parents=True, exist_ok=True)

    files = [
        CA_KEY_FILE, CA_CERT_FILE,
        SERVER_KEY_FILE, SERVER_CERT_FILE,
    ]

    if any(path.exists() for path in files):
        print("ERROR: Existing certificate files found.")
        print("No files were overwritten.")
        return

    password = getpass("Enter a new strong certificate password: ")

    if len(password) < 12:
        print("ERROR: Password must be at least 12 characters.")
        return

    confirmation = getpass("Confirm certificate password: ")

    if password != confirmation:
        print("ERROR: Passwords do not match.")
        return

    password_bytes = password.encode("utf-8")
    now = datetime.now(timezone.utc)

    ca_key = rsa.generate_private_key(
        public_exponent=65537, key_size=3072
    )
    server_key = rsa.generate_private_key(
        public_exponent=65537, key_size=3072
    )

    ca_subject = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "Security Log Analyzer Local CA",
        )
    ])

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0),
            critical=True,
        )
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
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                ca_key.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_subject = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "Security Log Analyzer Central Server",
        )
    ])

    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_subject)
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=397))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.SubjectAlternativeName([
                x509.IPAddress(ip_address(SERVER_IP)),
                x509.IPAddress(ip_address("127.0.0.1")),
                x509.DNSName("localhost"),
            ]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.SERVER_AUTH,
            ]),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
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
            x509.SubjectKeyIdentifier.from_public_key(
                server_key.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    encryption = serialization.BestAvailableEncryption(
        password_bytes
    )

    CA_KEY_FILE.write_bytes(
        ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            encryption,
        )
    )

    SERVER_KEY_FILE.write_bytes(
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            encryption,
        )
    )

    CA_CERT_FILE.write_bytes(
        ca_cert.public_bytes(serialization.Encoding.PEM)
    )

    SERVER_CERT_FILE.write_bytes(
        server_cert.public_bytes(serialization.Encoding.PEM)
    )

    # Verify private key and certificate compatibility.
    loaded_key = serialization.load_pem_private_key(
        SERVER_KEY_FILE.read_bytes(),
        password=password_bytes,
    )

    if loaded_key.public_key().public_numbers() != (
        server_cert.public_key().public_numbers()
    ):
        raise RuntimeError("Server key and certificate do not match.")

    # Verify certificate loading through Python's TLS implementation.
    import ssl

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        certfile=str(SERVER_CERT_FILE),
        keyfile=str(SERVER_KEY_FILE),
        password=password,
    )

    print("\nSUCCESS: New certificates generated and verified.")
    print("CA certificate:", CA_CERT_FILE)
    print("Server certificate:", SERVER_CERT_FILE)
    print("Private keys are password-encrypted.")
    print("Never share or upload private keys.")


if __name__ == "__main__":
    main()
