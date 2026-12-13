# Secure Message Exchange

**Amir Mohammad Aghabozorgi** · Data & Network Security · Sharif University of Technology

Two users obtain certificates, sign Diffie–Hellman shares and exchange an ASCII message through a four-round Feistel cipher. The entire protocol runs in one Python process. You can trace the first two characters of `HELLO B` from the bytes `48 45` to the ciphertext block `E4 C0` in [the technical report](report/DNS_Project_Report.pdf).

> **Educational simulation.** The RSA primes are small, the digest is one byte and message blocks have no authentication tag. The demo and status screen show the teaching key. Use sample text only.

## Run the example

Use Python 3.10 or later. The program and tests use only the standard library. No installation, network service or key files are needed. From the extracted repository root, run

```bash
python secure_crypto_system.py --demo --seed 20260704 --message "HELLO B"
```

The last four lines are

```text
Shared demo key: 54357 (0xD455)
Ciphertext blocks: [58560, 21463, 44115, 33842]
Recovered: 'HELLO B'
Round-trip success: True
```

The example was verified with CPython 3.12.16 and 3.13.5. Use one of those versions to reproduce the exact sampling sequence. The plain `--demo` flag uses the same seed and message. Only demo mode accepts `--seed` and `--message`.

### Try the menu

```bash
python secure_crypto_system.py
```

1. Choose **1** to create the certification authority (CA), users and certificates.
2. Choose **2** to verify the signed shares and establish a common key.
3. Choose **3** and enter `Hi`. An even-length message receives an extra padding block, so the console prints two integers.
4. Choose **4** and press Enter to reuse those blocks. B should display `'Hi'`. You can also paste the comma-separated integers from the same session.
5. Choose **5** to inspect public keys, certificate checks, the session key and the last ciphertext. Choose **6** to exit.

The menu uses operating-system randomness through `secrets.SystemRandom`. Its ciphertext will generally differ from the demo. Establishing another key clears the previous session and ciphertext even if the new exchange fails. Reinitializing also replaces the participants.

## How the exchange works

```mermaid
sequenceDiagram
    participant A as User A
    participant CA as Certification authority
    participant B as User B
    A->>CA: Register A and RSA public key
    CA-->>A: Signed certificate for A
    B->>CA: Register B and RSA public key
    CA-->>B: Signed certificate for B
    A->>B: Certificate for A
    B->>A: Certificate for B
    Note over A,B: Check identities, keys and CA signatures
    A->>B: X and signature from A
    B->>A: Y and signature from B
    Note over A,B: Verify shares and derive the same key
    A->>B: Encrypted 16-bit blocks
    Note right of B: Invert rounds and check padding
```

The arrows represent data passed through function calls. A and B have access to a trusted CA public key and local enrollment records. The simulator can compare both derived values in memory. There is no network transport or separate key-confirmation message.

| Stage | Rule implemented in Python |
| --- | --- |
| RSA | Sample two distinct primes in 50–200 for each role. Exclude primes used by earlier roles. Derive the inverse of 257 with the extended Euclidean algorithm. |
| Certificates | Sign the XOR of the bytes of `user_id\|n\|e`. Check the expected identity, key domain and CA signature. Compare the certified key with the local record. |
| Signed DH | Use prime 65,521 and base 11. Encode each share in exactly two big-endian bytes. Check the subgroup and signatures. Retry trivial local shares or secrets within a limit of 64 attempts. |
| Message framing | Encode ASCII, append `80` in hexadecimal and add `00` if needed. Read each pair as one big-endian integer. Even an empty message occupies one block. |
| Feistel cipher | Split a block into two bytes. Each round mixes the right half with a subkey, substitutes both nibbles and permutes eight bits. Reverse the round equations and key order to decrypt. |

Manual ciphertext fields must contain one to five ASCII digits and represent integers in 0–65,535. Whitespace around a field is allowed. B checks for a padding marker within the final block and rejects non-ASCII plaintext.

### Use the package

```python
from crypto_lab import SecureCryptoSystem

system = SecureCryptoSystem()
system.initialize_system()
system.establish_shared_key()
blocks = system.encrypt_from_a("Hi")
assert len(blocks) == 2
assert system.decrypt_at_b(blocks) == "Hi"
```

## What the tests establish

```bash
python -m unittest discover -s tests -v
```

All **40 tests passed** on each of CPython 3.12.16 and 3.13.5. Counts below describe one run. The suite includes subprocess tests of the interactive menu and demo.

| Experiment | Coverage |
| --- | --- |
| RSA arithmetic | All 465 prime pairs and 256 digest values per pair, plus integer boundary cases and 50 seeded key pairs |
| Group and session behavior | Exact group order, invalid shares, certificate and signature failures, retry limits and state after rekeying |
| End-to-end exchange | 100 seeded sessions × 6 messages, including all 128 ASCII codes |
| Round function | All 65,536 half-block and subkey pairs checked against a separate bit-string calculation |
| Block inversion | 65,536 plaintexts × 7 master keys covering 5 distinct schedules, for 458,752 checks |
| Key schedule | Enumeration of all 65,536 master keys gives 2,048 schedules with 32 keys each |
| Input handling | Malformed padding, decimal fields, non-ASCII text, option order, end of input and control characters |

### Why a successful round trip is insufficient

- **Signatures.** XOR gives `AB` and `BA` the same digest. The test suite shows that the same signature verifies for both. The certificate format also lacks expiry, revocation and chain validation.
- **Key agreement.** The base has order 32,760. Subgroup membership still allows lower-order elements. Signing a share alone leaves both identities and the rest of the session transcript unbound. The shared integer goes directly to the cipher.
- **Key schedule.** Each round selects eight bits from the same eleven overlapping XOR terms. For example, hexadecimal keys `0000`, `0001` and `FFFF` all yield four zero subkeys. The report derives the exact schedule count.
- **Message integrity.** Repeated plaintext blocks give repeated ciphertext blocks. A test swaps two blocks of `ABCDAB` and recovers `CDABAB` with valid padding. Padding cannot authenticate a message.

Use an established, maintained protocol such as TLS 1.3 for real communications. This exercise intentionally exposes arithmetic and intermediate values that a deployed application would protect.

## Repository guide

| Path | Contents |
| --- | --- |
| [secure_crypto_system.py](secure_crypto_system.py) | Console menu, status and deterministic example |
| [crypto_lab/rsa.py](crypto_lab/rsa.py) | Number theory, RSA integer operations and signatures |
| [crypto_lab/pki.py](crypto_lab/pki.py) | Certificates, users and issuer |
| [crypto_lab/dh.py](crypto_lab/dh.py) | Signed shares, group checks and agreement |
| [crypto_lab/feistel.py](crypto_lab/feistel.py) | Subkeys, substitution, permutation, framing and parsing |
| [crypto_lab/system.py](crypto_lab/system.py) | Session lifecycle and A-to-B message API |
| [tests/](tests/) | Arithmetic, cipher, protocol and console tests |
| [report/](report/) | [LaTeX source](report/DNS_Project_Report.tex), [PDF](report/DNS_Project_Report.pdf) and [Sharif logo](report/sharif-logo.png) |

## Build the report

Reading the PDF requires no TeX installation. To compile it locally, use a TeX distribution with pdfLaTeX, latexmk, Latin Modern, TikZ, listings, booktabs, enumitem, microtype and the other packages declared in the preamble. A full TeX Live installation includes them.

```bash
cd report
latexmk -pdf -interaction=nonstopmode -halt-on-error -outdir=build DNS_Project_Report.tex
cd ..
```

The resulting copy is `report/build/DNS_Project_Report.pdf`. Build intermediates stay in the ignored directory. The supplied PDF is in `report/`.

## Further reading

The following specifications give context for the mechanisms studied here. The simulation does not implement these standards.

- [RFC 8017, Sections 5 and 8](https://www.rfc-editor.org/rfc/rfc8017.html) covers RSA primitives and signature schemes.
- [RFC 5280, Sections 4 and 6](https://www.rfc-editor.org/rfc/rfc5280.html) describes X.509 certificates and path validation.
- [RFC 5869, Section 2](https://www.rfc-editor.org/rfc/rfc5869.html) defines HKDF.
- [RFC 8446, Sections 4, 5 and 7](https://www.rfc-editor.org/rfc/rfc8446.html) describes the TLS 1.3 handshake, record layer and key schedule.

The university logo identifies the course affiliation. Its inclusion implies no institutional endorsement or grant of reuse rights.
