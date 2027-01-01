"""Unit tests for certificate parsing and TLS fetch fallback behavior.

Uses lightweight stubs for ``cryptography`` when it is not installed locally so
the module logic can still be verified outside a Home Assistant container.
"""

# ruff: noqa: D101, D102, D107

from __future__ import annotations

from datetime import UTC, datetime, timedelta
import importlib.util
import pathlib
import ssl
import sys
import types
import unittest
from unittest.mock import MagicMock, patch


def _install_cryptography_stubs() -> None:
    """Install minimal stubs for cryptography if unavailable in test env."""
    if importlib.util.find_spec("cryptography") is not None:
        return

    crypto = types.ModuleType("cryptography")
    x509 = types.ModuleType("cryptography.x509")
    x509_oid = types.ModuleType("cryptography.x509.oid")
    hazmat = types.ModuleType("cryptography.hazmat")
    primitives = types.ModuleType("cryptography.hazmat.primitives")
    hashes = types.ModuleType("cryptography.hazmat.primitives.hashes")
    asymmetric = types.ModuleType("cryptography.hazmat.primitives.asymmetric")
    rsa = types.ModuleType("cryptography.hazmat.primitives.asymmetric.rsa")
    ec = types.ModuleType("cryptography.hazmat.primitives.asymmetric.ec")
    dsa = types.ModuleType("cryptography.hazmat.primitives.asymmetric.dsa")
    ed25519 = types.ModuleType("cryptography.hazmat.primitives.asymmetric.ed25519")
    ed448 = types.ModuleType("cryptography.hazmat.primitives.asymmetric.ed448")

    class ExtensionNotFound(Exception):
        pass

    class SubjectAlternativeName:
        pass

    class NameOID:
        COMMON_NAME = "CN"

    class SHA256:
        pass

    class RSAPublicKey:
        pass

    class EllipticCurvePublicKey:
        pass

    class DSAPublicKey:
        pass

    class Ed25519PublicKey:
        pass

    class Ed448PublicKey:
        pass

    x509.Certificate = object
    x509.Name = object
    x509.ExtensionNotFound = ExtensionNotFound
    x509.SubjectAlternativeName = SubjectAlternativeName
    x509.load_der_x509_certificate = lambda der: None
    x509.oid = x509_oid
    x509_oid.NameOID = NameOID
    hashes.SHA256 = SHA256
    rsa.RSAPublicKey = RSAPublicKey
    ec.EllipticCurvePublicKey = EllipticCurvePublicKey
    dsa.DSAPublicKey = DSAPublicKey
    ed25519.Ed25519PublicKey = Ed25519PublicKey
    ed448.Ed448PublicKey = Ed448PublicKey
    asymmetric.rsa = rsa
    asymmetric.ec = ec
    asymmetric.dsa = dsa
    asymmetric.ed25519 = ed25519
    asymmetric.ed448 = ed448
    primitives.hashes = hashes
    primitives.asymmetric = asymmetric
    hazmat.primitives = primitives
    crypto.x509 = x509
    crypto.hazmat = hazmat

    for name, module in {
        "cryptography": crypto,
        "cryptography.x509": x509,
        "cryptography.x509.oid": x509_oid,
        "cryptography.hazmat": hazmat,
        "cryptography.hazmat.primitives": primitives,
        "cryptography.hazmat.primitives.hashes": hashes,
        "cryptography.hazmat.primitives.asymmetric": asymmetric,
        "cryptography.hazmat.primitives.asymmetric.rsa": rsa,
        "cryptography.hazmat.primitives.asymmetric.ec": ec,
        "cryptography.hazmat.primitives.asymmetric.dsa": dsa,
        "cryptography.hazmat.primitives.asymmetric.ed25519": ed25519,
        "cryptography.hazmat.primitives.asymmetric.ed448": ed448,
    }.items():
        sys.modules[name] = module


_install_cryptography_stubs()

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "custom_components" / "cert_monitor"))

import cert_checker  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402


def _fake_public_key(key_class: type, key_size: int, curve_name: str | None = None):
    """Return a key that passes isinstance checks for the real or stubbed class."""
    key = MagicMock(spec=key_class)
    key.key_size = key_size
    if curve_name is not None:
        key.curve = types.SimpleNamespace(name=curve_name)
    return key


class _FakeAttr:
    def __init__(self, value: str) -> None:
        self.value = value


class _FakeName:
    def __init__(self, cn: str, dn: str) -> None:
        self._cn = cn
        self._dn = dn

    def get_attributes_for_oid(self, _oid):
        return [_FakeAttr(self._cn)] if self._cn else []

    def rfc4514_string(self) -> str:
        return self._dn


class _FakeSanEntry:
    def __init__(self, value: str) -> None:
        self.value = value


class _FakeExtension:
    def __init__(self, values: list[str]) -> None:
        self.value = [_FakeSanEntry(v) for v in values]


class _FakeExtensions:
    def __init__(self, sans: list[str] | None) -> None:
        self._sans = sans

    def get_extension_for_class(self, _cls):
        if self._sans is None:
            raise x509.ExtensionNotFound("No SAN extension", None)
        return _FakeExtension(self._sans)


class _FakeOID:
    def __init__(self, name: str, dotted: str = "1.2.3.4") -> None:
        self._name = name
        self.dotted_string = dotted


class _FakeCert:
    def __init__(
        self,
        *,
        not_before: datetime,
        not_after: datetime,
        public_key,
        cn: str = "router.example.com",
        sans: list[str] | None = None,
    ) -> None:
        self.subject = _FakeName(cn, f"CN={cn}")
        self.issuer = _FakeName("E5", "CN=E5,O=Let's Encrypt,C=US")
        self.not_valid_before_utc = not_before
        self.not_valid_after_utc = not_after
        self.not_valid_before = not_before.replace(tzinfo=None)
        self.not_valid_after = not_after.replace(tzinfo=None)
        self._public_key = public_key
        self.signature_algorithm_oid = _FakeOID("ecdsa-with-SHA384")
        self.serial_number = 0x1A2B3C
        self.extensions = _FakeExtensions(sans)

    def public_key(self):
        return self._public_key

    def fingerprint(self, _hash):
        return bytes(range(32))


class TestCertChecker(unittest.TestCase):
    """Tests for parse_der_certificate and fetch_certificate_info."""

    def test_valid_ec_certificate(self) -> None:
        now = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)
        fake_cert = _FakeCert(
            not_before=now - timedelta(days=30),
            not_after=now + timedelta(days=60),
            public_key=_fake_public_key(ec.EllipticCurvePublicKey, 256, "secp256r1"),
            sans=["router.example.com", "*.example.com"],
        )

        with patch.object(
            cert_checker.x509, "load_der_x509_certificate", return_value=fake_cert
        ):
            info = cert_checker.parse_der_certificate(
                b"dummy",
                host="192.168.1.1",
                port=443,
                server_name="router.example.com",
                is_valid=True,
                error=None,
                now=now,
            )

        self.assertEqual(info.status, "valid")
        self.assertTrue(info.is_valid)
        self.assertFalse(info.is_expired)
        self.assertEqual(info.days_remaining, 60.0)
        self.assertEqual(info.common_name, "router.example.com")
        self.assertEqual(info.key_type, "EC")
        self.assertEqual(info.key_length, 256)
        self.assertEqual(info.key_curve, "secp256r1")
        self.assertEqual(info.key_summary, "EC secp256r1 (256-bit)")
        self.assertEqual(info.issuer_common_name, "E5")
        self.assertEqual(info.serial_number, "1A2B3C")
        self.assertEqual(info.sans, ["router.example.com", "*.example.com"])
        self.assertIsNone(info.error)

    def test_expired_rsa_certificate(self) -> None:
        now = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)
        fake_cert = _FakeCert(
            not_before=now - timedelta(days=95),
            not_after=now - timedelta(days=5),
            public_key=_fake_public_key(rsa.RSAPublicKey, 2048),
            sans=None,
        )

        with patch.object(
            cert_checker.x509, "load_der_x509_certificate", return_value=fake_cert
        ):
            info = cert_checker.parse_der_certificate(
                b"dummy",
                host="edge.example.com",
                port=443,
                server_name="edge.example.com",
                is_valid=False,
                error="certificate has expired",
                now=now,
            )

        self.assertEqual(info.status, "expired")
        self.assertFalse(info.is_valid)
        self.assertTrue(info.is_expired)
        self.assertEqual(info.days_remaining, -5.0)
        self.assertEqual(info.key_type, "RSA")
        self.assertEqual(info.key_length, 2048)
        self.assertEqual(info.sans, [])
        self.assertEqual(info.error, "certificate has expired")

    def test_fetch_falls_back_on_verification_error(self) -> None:
        now = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)
        fake_cert = _FakeCert(
            not_before=now - timedelta(days=10),
            not_after=now + timedelta(days=80),
            public_key=_fake_public_key(rsa.RSAPublicKey, 4096),
        )
        verify_err = ssl.SSLCertVerificationError(1, "self-signed certificate")
        verify_err.verify_message = "self-signed certificate"

        with (
            patch.object(
                cert_checker,
                "_fetch_der_cert",
                side_effect=[verify_err, b"unverified-der"],
            ) as mock_fetch,
            patch.object(
                cert_checker.x509,
                "load_der_x509_certificate",
                return_value=fake_cert,
            ),
        ):
            info = cert_checker.fetch_certificate_info(
                host="127.0.0.1",
                port=8123,
                server_name="ha.example.com",
                verify_ssl=True,
            )

        self.assertEqual(mock_fetch.call_count, 2)
        self.assertFalse(info.is_valid)
        self.assertEqual(info.status, "invalid")
        self.assertEqual(info.error, "self-signed certificate")
        self.assertEqual(info.key_length, 4096)
        self.assertEqual(info.server_name, "ha.example.com")


if __name__ == "__main__":
    unittest.main()
