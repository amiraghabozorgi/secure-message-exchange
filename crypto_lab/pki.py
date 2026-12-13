"""A single trusted issuer and two in-memory certificate holders."""

from dataclasses import dataclass, replace
from math import gcd
from random import Random

from .rsa import (
    MODULI,
    PUBLIC_EXPONENT,
    PrivateKey,
    PublicKey,
    generate_rsa_keys,
    sign,
    verify,
)


def _valid_name(name: object) -> bool:
    return isinstance(name, str) and name.isascii() and name.isalnum()


@dataclass(frozen=True)
class Certificate:
    user_id: str
    n: int
    e: int
    signature_ca: int

    @property
    def public_key(self) -> PublicKey:
        return self.n, self.e

    def payload(self) -> str:
        """The pipe delimiter cannot occur in an allowed identifier."""
        return f"{self.user_id}|{self.n}|{self.e}"


class User:
    def __init__(self, name: str) -> None:
        if not _valid_name(name):
            raise ValueError("Use a nonempty ASCII alphanumeric identifier")
        self.name = name
        self.public_key: PublicKey | None = None
        self.private_key: PrivateKey | None = None
        self.certificate: Certificate | None = None

    def generate_keys(
        self, rng: Random | None = None, *, avoid: tuple[int, ...] = ()
    ) -> PublicKey:
        self.public_key, self.private_key = generate_rsa_keys(rng, avoid=avoid)
        self.certificate = None
        return self.public_key

    def require_keys(self) -> tuple[PublicKey, PrivateKey]:
        if self.public_key is None or self.private_key is None:
            raise RuntimeError(f"Missing RSA keys for {self.name}")
        return self.public_key, self.private_key


class CertificateAuthority:
    def __init__(self) -> None:
        self.public_key: PublicKey | None = None
        self.private_key: PrivateKey | None = None

    def generate_keys(self, rng: Random | None = None) -> PublicKey:
        self.public_key, self.private_key = generate_rsa_keys(rng)
        return self.public_key

    def issue_certificate(self, user: User) -> Certificate:
        if self.private_key is None:
            raise RuntimeError("Missing CA keys")
        (n, e), _ = user.require_keys()
        if not _valid_name(user.name) or gcd(n, self.private_key[0]) != 1:
            raise ValueError("Invalid identifier or RSA factor shared with the CA")
        cert = Certificate(user.name, n, e, 0)
        user.certificate = replace(cert, signature_ca=sign(cert.payload(), self.private_key))
        return user.certificate

    def verify_certificate(
        self, certificate: Certificate | None, expected_user_id: str
    ) -> bool:
        """Check the expected identity, course key domain and CA signature."""
        if self.public_key is None:
            raise RuntimeError("Missing trusted CA public key")
        return (
            isinstance(certificate, Certificate)
            and _valid_name(certificate.user_id)
            and certificate.user_id == expected_user_id
            and type(certificate.n) is int
            and certificate.n in MODULI
            and gcd(certificate.n, self.public_key[0]) == 1
            and type(certificate.e) is int
            and certificate.e == PUBLIC_EXPONENT
            and verify(certificate.payload(), certificate.signature_ca, self.public_key)
        )


def certified_key(user: User, ca: CertificateAuthority) -> PublicKey:
    """In this simulation the registered local key is also available for comparison."""
    cert = user.certificate
    if cert is None or not ca.verify_certificate(cert, user.name):
        raise RuntimeError(f"Certificate verification failed for {user.name}")
    public, _ = user.require_keys()
    if cert.public_key != public:
        raise RuntimeError(f"Certificate does not match the key of {user.name}")
    return cert.public_key
