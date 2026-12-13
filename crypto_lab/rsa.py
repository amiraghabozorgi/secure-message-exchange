"""Small-integer RSA and the one-byte XOR digest used in the course."""

from random import Random
from secrets import SystemRandom

PublicKey = tuple[int, int]
PrivateKey = tuple[int, int]
HashableInput = str | bytes | bytearray | int
PUBLIC_EXPONENT = 257


def is_prime(number: int) -> bool:
    """Trial division for the small prime interval in this exercise."""
    if type(number) is not int:
        raise TypeError("Expected an integer")
    if number < 2:
        return False
    if number % 2 == 0:
        return number == 2
    divisor = 3
    while divisor * divisor <= number:
        if number % divisor == 0:
            return False
        divisor += 2
    return True


PRIMES = tuple(p for p in range(50, 201) if is_prime(p))
MODULI = frozenset(p * q for p in PRIMES for q in PRIMES if p < q)


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Return g, x, y with ax + by = g = gcd(a, b) >= 0."""
    if type(a) is not int or type(b) is not int:
        raise TypeError("Expected two integers")
    x, u = 1, 0
    y, v = 0, 1
    while b:
        quotient, remainder = divmod(a, b)
        a, b = b, remainder
        x, u = u, x - quotient * u
        y, v = v, y - quotient * v
    return (a, x, y) if a >= 0 else (-a, -x, -y)


def modular_inverse(value: int, modulus: int) -> int:
    if type(modulus) is not int or modulus < 2:
        raise ValueError("Modulus must be an integer greater than one")
    divisor, coefficient, _ = extended_gcd(value, modulus)
    if divisor != 1:
        raise ValueError("No multiplicative inverse exists")
    return coefficient % modulus


def generate_rsa_keys(
    rng: Random | None = None, *, avoid: tuple[int, ...] = ()
) -> tuple[PublicKey, PrivateKey]:
    """Draw two distinct primes, excluding factors of previously issued moduli."""
    source = SystemRandom() if rng is None else rng
    pool = [p for p in PRIMES if all(n % p for n in avoid)]
    if len(pool) < 2:
        raise ValueError("Too few unused primes for another key pair")
    p, q = source.sample(pool, 2)
    n = p * q
    # Neither p-1 nor q-1 can be divisible by the prime 257.
    d = modular_inverse(PUBLIC_EXPONENT, (p - 1) * (q - 1))
    return (n, PUBLIC_EXPONENT), (n, d)


def _apply(value: int, key: tuple[int, int]) -> int:
    if not isinstance(key, tuple) or len(key) != 2:
        raise ValueError("Expected an RSA (modulus, exponent) pair")
    n, exponent = key
    if type(n) is not int or type(exponent) is not int or not 1 < exponent < n:
        raise ValueError("Invalid RSA modulus or exponent")
    if type(value) is not int or not 0 <= value < n:
        raise ValueError("RSA input must be an integer in [0, n)")
    return pow(value, exponent, n)


def rsa_encrypt_integer(message: int, public_key: PublicKey) -> int:
    """Textbook RSA on one representative, without encryption padding."""
    return _apply(message, public_key)


def rsa_decrypt_integer(ciphertext: int, private_key: PrivateKey) -> int:
    return _apply(ciphertext, private_key)


def simple_hash(data: HashableInput) -> int:
    """XOR bytes, encoding text as UTF-8 and integers in minimal big-endian form."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    elif type(data) is int:
        if data < 0:
            raise ValueError("Cannot encode a negative integer")
        data = data.to_bytes(max(1, (data.bit_length() + 7) // 8), "big")
    elif not isinstance(data, (bytes, bytearray)):
        raise TypeError("Expected text, bytes, a bytearray or a nonnegative integer")
    digest = 0
    for byte in data:
        digest ^= byte
    return digest


def sign(data: HashableInput, private_key: PrivateKey) -> int:
    """Apply the private RSA operation directly to the toy digest."""
    return _apply(simple_hash(data), private_key)


def verify(data: HashableInput, signature: int, public_key: PublicKey) -> bool:
    """Require a canonical signature representative and a matching digest."""
    try:
        recovered = _apply(signature, public_key)
    except ValueError:
        return False
    return recovered == simple_hash(data)
