"""TLS certificate fetching and X.509 parsing helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import socket
import ssl
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed448,
    ed25519,
    rsa,
)
from cryptography.x509.oid import NameOID


class CertConnectionError(Exception):
    """Raised when the remote host cannot be reached or does not speak TLS."""


@dataclass(slots=True)
class CertificateInfo:
    """Parsed metadata for a TLS server certificate."""

    host: str
    port: int
    server_name: str
    subject: str
    common_name: str | None
    issuer: str
    issuer_common_name: str | None
    not_before: datetime
    not_after: datetime
    days_remaining: float
    key_type: str
    key_length: int | None
    key_curve: str | None
    key_summary: str
    signature_algorithm: str
    serial_number: str
    sha256_fingerprint: str
    sans: list[str] = field(default_factory=list)
    is_valid: bool = True
    is_expired: bool = False
    status: str = "valid"
    error: str | None = None
    last_checked: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    def as_attributes(self) -> dict[str, Any]:
        """Return a JSON-serializable dict suitable for HA entity attributes."""
        return {
            "host": self.host,
            "port": self.port,
            "server_name": self.server_name,
            "subject": self.subject,
            "common_name": self.common_name,
            "issuer": self.issuer,
            "issuer_common_name": self.issuer_common_name,
            "not_before": self.not_before.isoformat(),
            "not_after": self.not_after.isoformat(),
            "days_remaining": self.days_remaining,
            "key_type": self.key_type,
            "key_length": self.key_length,
            "key_curve": self.key_curve,
            "key_summary": self.key_summary,
            "signature_algorithm": self.signature_algorithm,
            "serial_number": self.serial_number,
            "sha256_fingerprint": self.sha256_fingerprint,
            "sans": self.sans,
            "is_valid": self.is_valid,
            "is_expired": self.is_expired,
            "status": self.status,
            "error": self.error,
            "last_checked": self.last_checked.isoformat(),
        }


def _as_utc(dt: datetime) -> datetime:
    """Ensure a datetime is timezone-aware in UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _get_common_name(name: x509.Name) -> str | None:
    """Extract the first Common Name attribute from an X.509 Name."""
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if attrs:
        value = attrs[0].value
        return value if isinstance(value, str) else value.decode("utf-8", "replace")
    return None


def _extract_key_info(cert: x509.Certificate) -> tuple[str, int | None, str | None, str]:
    """Return (key_type, key_length_bits, curve_name, human_summary)."""
    public_key = cert.public_key()
    if isinstance(public_key, rsa.RSAPublicKey):
        bits = public_key.key_size
        return ("RSA", bits, None, f"RSA ({bits}-bit)")
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        bits = public_key.key_size
        curve = public_key.curve.name
        return ("EC", bits, curve, f"EC {curve} ({bits}-bit)")
    if isinstance(public_key, dsa.DSAPublicKey):
        bits = public_key.key_size
        return ("DSA", bits, None, f"DSA ({bits}-bit)")
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return ("Ed25519", 256, "Ed25519", "Ed25519 (256-bit)")
    if isinstance(public_key, ed448.Ed448PublicKey):
        return ("Ed448", 448, "Ed448", "Ed448 (448-bit)")

    key_type = type(public_key).__name__
    bits = getattr(public_key, "key_size", None)
    summary = f"{key_type} ({bits}-bit)" if bits is not None else key_type
    return (key_type, bits, None, summary)


def _extract_sans(cert: x509.Certificate) -> list[str]:
    """Extract Subject Alternative Names as strings."""
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []

    sans: list[str] = []
    for entry in ext.value:
        sans.append(str(entry.value))
    return sans


def _get_signature_algorithm(cert: x509.Certificate) -> str:
    """Return a readable signature algorithm name."""
    oid = cert.signature_algorithm_oid
    name = getattr(oid, "_name", None)
    if name and name != "Unknown OID":
        return str(name)
    return oid.dotted_string


def _fetch_der_cert(
    host: str,
    port: int,
    server_name: str,
    timeout: int,
    verify: bool,
) -> bytes:
    """Open a TLS connection and return the peer certificate in DER format."""
    if verify:
        context = ssl.create_default_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=server_name) as tls_sock:
                der_cert = tls_sock.getpeercert(binary_form=True)
                if not der_cert:
                    raise CertConnectionError(
                        f"No TLS certificate returned by {host}:{port}"
                    )
                return der_cert
    except ssl.SSLCertVerificationError:
        raise
    except (OSError, ssl.SSLError, TimeoutError) as err:
        raise CertConnectionError(
            f"Unable to connect to {host}:{port} ({err})"
        ) from err


def parse_der_certificate(
    der_cert: bytes,
    *,
    host: str,
    port: int,
    server_name: str,
    is_valid: bool,
    error: str | None,
    now: datetime | None = None,
) -> CertificateInfo:
    """Parse DER-encoded X.509 certificate bytes into a CertificateInfo."""
    checked_at = _as_utc(now or datetime.now(timezone.utc))
    cert = x509.load_der_x509_certificate(der_cert)

    not_before = _as_utc(
        getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
    )
    not_after = _as_utc(
        getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    )

    delta_seconds = (not_after - checked_at).total_seconds()
    days_remaining = round(delta_seconds / 86400.0, 1)
    is_expired = checked_at >= not_after
    not_yet_valid = checked_at < not_before

    effective_valid = is_valid and not is_expired and not not_yet_valid
    effective_error = error
    if effective_error is None:
        if is_expired:
            effective_error = "Certificate is expired"
        elif not_yet_valid:
            effective_error = "Certificate is not yet valid"

    if is_expired:
        status = "expired"
    elif not effective_valid:
        status = "invalid"
    else:
        status = "valid"

    key_type, key_length, key_curve, key_summary = _extract_key_info(cert)
    fingerprint = ":".join(f"{byte:02X}" for byte in cert.fingerprint(hashes.SHA256()))
    serial_number = format(cert.serial_number, "X")

    return CertificateInfo(
        host=host,
        port=port,
        server_name=server_name,
        subject=cert.subject.rfc4514_string(),
        common_name=_get_common_name(cert.subject),
        issuer=cert.issuer.rfc4514_string(),
        issuer_common_name=_get_common_name(cert.issuer),
        not_before=not_before,
        not_after=not_after,
        days_remaining=days_remaining,
        key_type=key_type,
        key_length=key_length,
        key_curve=key_curve,
        key_summary=key_summary,
        signature_algorithm=_get_signature_algorithm(cert),
        serial_number=serial_number,
        sha256_fingerprint=fingerprint,
        sans=_extract_sans(cert),
        is_valid=effective_valid,
        is_expired=is_expired,
        status=status,
        error=effective_error,
        last_checked=checked_at,
    )


def fetch_certificate_info(
    host: str,
    port: int = 443,
    server_name: str | None = None,
    verify_ssl: bool = True,
    timeout: int = 10,
) -> CertificateInfo:
    """Fetch and parse a TLS certificate from an HTTPS endpoint.

    When ``verify_ssl`` is True and verification fails (for example, because the
    certificate is expired, self-signed, or mismatched), the peer certificate is
    still retrieved without verification so Home Assistant can display all
    certificate metadata alongside ``is_valid=False`` and the error reason.
    """
    effective_sni = (server_name or "").strip() or host
    is_valid = True
    error: str | None = None

    if verify_ssl:
        try:
            der_cert = _fetch_der_cert(
                host=host,
                port=port,
                server_name=effective_sni,
                timeout=timeout,
                verify=True,
            )
        except ssl.SSLCertVerificationError as verify_err:
            is_valid = False
            error = verify_err.verify_message or str(verify_err)
            der_cert = _fetch_der_cert(
                host=host,
                port=port,
                server_name=effective_sni,
                timeout=timeout,
                verify=False,
            )
    else:
        der_cert = _fetch_der_cert(
            host=host,
            port=port,
            server_name=effective_sni,
            timeout=timeout,
            verify=False,
        )

    return parse_der_certificate(
        der_cert,
        host=host,
        port=port,
        server_name=effective_sni,
        is_valid=is_valid,
        error=error,
    )
