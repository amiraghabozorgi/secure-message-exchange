"""Four-round 16-bit Feistel network and ASCII message framing."""

from collections.abc import Sequence

FEISTEL_ROUNDS = 4
SBOX = (12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2)
PERMUTATION = (0, 4, 2, 6, 1, 5, 3, 7)


def _require_uint(value: int, bits: int, label: str) -> None:
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError(f"{label} must be an unsigned {bits}-bit integer")


def derive_round_keys(master_key: int) -> tuple[int, ...]:
    _require_uint(master_key, 16, "Master key")
    return tuple(
        ((master_key >> i) ^ (master_key >> (i + 4))) & 0xFF
        for i in range(1, FEISTEL_ROUNDS + 1)
    )


def permute_byte(value: int) -> int:
    """Output bit i copies input bit PERMUTATION[i], counting from the MSB."""
    _require_uint(value, 8, "Permutation input")
    result = 0
    for position in PERMUTATION:
        result = (result << 1) | ((value >> (7 - position)) & 1)
    return result


# The substitution and permutation depend only on the XOR of half and subkey.
_SP = tuple(permute_byte((SBOX[x >> 4] << 4) | SBOX[x & 15]) for x in range(256))


def feistel_function(right_half: int, round_key: int) -> int:
    _require_uint(right_half, 8, "Half block")
    _require_uint(round_key, 8, "Round key")
    return _SP[right_half ^ round_key]


def _encrypt(block: int, keys: tuple[int, ...]) -> int:
    _require_uint(block, 16, "Plaintext block")
    left, right = block >> 8, block & 0xFF
    for key in keys:
        left, right = right, left ^ feistel_function(right, key)
    return (left << 8) | right


def _decrypt(block: int, keys: tuple[int, ...]) -> int:
    _require_uint(block, 16, "Ciphertext block")
    left, right = block >> 8, block & 0xFF
    for key in reversed(keys):
        left, right = right ^ feistel_function(left, key), left
    return (left << 8) | right


def feistel_encrypt(block: int, master_key: int) -> int:
    return _encrypt(block, derive_round_keys(master_key))


def feistel_decrypt(block: int, master_key: int) -> int:
    return _decrypt(block, derive_round_keys(master_key))


def add_iso7816_padding(data: bytes, block_size_bytes: int = 2) -> bytes:
    """Append a marker, then enough zeroes to reach a block boundary."""
    if type(block_size_bytes) is not int or block_size_bytes <= 0:
        raise ValueError("Block size must be a positive integer")
    if not isinstance(data, bytes):
        raise TypeError("Padding requires bytes")
    return data + b"\x80" + bytes((-len(data) - 1) % block_size_bytes)


def remove_iso7816_padding(data: bytes, block_size_bytes: int = 2) -> bytes:
    if type(block_size_bytes) is not int or block_size_bytes <= 0:
        raise ValueError("Block size must be a positive integer")
    if not isinstance(data, bytes):
        raise TypeError("Padding requires bytes")
    if not data or len(data) % block_size_bytes:
        raise ValueError("Expected complete, nonempty padded blocks")
    tail = data[-block_size_bytes:].rstrip(b"\x00")
    if not tail.endswith(b"\x80"):
        raise ValueError("Missing padding marker in the final block")
    padding_length = block_size_bytes - len(tail) + 1
    return data[:-padding_length]


def message_to_plain_blocks(message: str) -> tuple[bytes, tuple[int, ...]]:
    if not isinstance(message, str) or not message.isascii():
        raise ValueError("The message must be ASCII text (codes 0 to 127)")
    padded = add_iso7816_padding(message.encode("ascii"))
    blocks = tuple((padded[i] << 8) | padded[i + 1] for i in range(0, len(padded), 2))
    return padded, blocks


def encrypt_message(message: str, master_key: int) -> tuple[int, ...]:
    """Expand the key once for the whole message."""
    keys = derive_round_keys(master_key)
    _, blocks = message_to_plain_blocks(message)
    return tuple(_encrypt(block, keys) for block in blocks)


def decrypt_message(ciphertext_blocks: Sequence[int], master_key: int) -> str:
    if (
        not isinstance(ciphertext_blocks, Sequence)
        or isinstance(ciphertext_blocks, (str, bytes, bytearray))
        or not ciphertext_blocks
    ):
        raise ValueError("Expected a nonempty sequence of 16-bit integers")
    keys = derive_round_keys(master_key)
    padded = bytearray()
    for block in ciphertext_blocks:
        padded.extend(_decrypt(block, keys).to_bytes(2, "big"))
    try:
        return remove_iso7816_padding(bytes(padded)).decode("ascii")
    except UnicodeDecodeError as error:
        raise ValueError("Decrypted bytes are outside the ASCII range") from error


def parse_ciphertext_blocks(text: str) -> tuple[int, ...]:
    """Parse one to five ASCII digits per field, with optional outer whitespace."""
    if not isinstance(text, str) or not text.isascii():
        raise ValueError("Expected ASCII decimal blocks")
    blocks = []
    for index, field in enumerate(text.split(","), 1):
        token = field.strip()
        if not token.isdecimal() or len(token) > 5:
            raise ValueError(f"Block {index} must have 1 to 5 digits and be in 0..65535")
        block = int(token)
        _require_uint(block, 16, f"Block {index}")
        blocks.append(block)
    return tuple(blocks)
