"""State transitions for one in-memory A-to-B conversation."""

from collections.abc import Sequence
from random import Random
from secrets import SystemRandom

from .dh import DHExchangeResult, diffie_hellman_exchange
from .feistel import decrypt_message, encrypt_message
from .pki import CertificateAuthority, User, certified_key


class SecureCryptoSystem:
    """Keep certificates across exchanges and ciphertext only within one session."""

    def __init__(self, rng: Random | None = None) -> None:
        self.rng = SystemRandom() if rng is None else rng
        self.ca = CertificateAuthority()
        self.user_a = User("A")
        self.user_b = User("B")
        self.initialized = False
        self.dh_result: DHExchangeResult | None = None
        self.last_ciphertext: tuple[int, ...] | None = None

    @property
    def master_key(self) -> int | None:
        return None if self.dh_result is None else self.dh_result.master_key

    def _clear_session(self) -> None:
        self.dh_result = None
        self.last_ciphertext = None

    def initialize_system(self) -> None:
        """Invalidate the old session before attempting to issue new certificates."""
        self._clear_session()
        self.initialized = False
        self.ca = CertificateAuthority()
        self.user_a, self.user_b = User("A"), User("B")
        ca_n, _ = self.ca.generate_keys(self.rng)
        a_n, _ = self.user_a.generate_keys(self.rng, avoid=(ca_n,))
        self.user_b.generate_keys(self.rng, avoid=(ca_n, a_n))
        for user in (self.user_a, self.user_b):
            self.ca.issue_certificate(user)
            certified_key(user, self.ca)
        self.initialized = True

    def establish_shared_key(self) -> int:
        self._clear_session()
        if not self.initialized:
            raise RuntimeError("Initialize the system first (option 1)")
        self.dh_result = diffie_hellman_exchange(self.user_a, self.user_b, self.ca, self.rng)
        return self.dh_result.master_key

    def _require_session(self) -> int:
        if self.dh_result is None:
            raise RuntimeError("Establish the shared key first (option 2)")
        return self.dh_result.master_key

    def encrypt_from_a(self, message: str) -> tuple[int, ...]:
        self.last_ciphertext = encrypt_message(message, self._require_session())
        return self.last_ciphertext

    def decrypt_at_b(self, ciphertext_blocks: Sequence[int]) -> str:
        return decrypt_message(ciphertext_blocks, self._require_session())
