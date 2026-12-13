#!/usr/bin/env python3
"""Simulate a signed key exchange and a 16-bit Feistel cipher for coursework."""

import argparse
import random

from crypto_lab import SecureCryptoSystem
from crypto_lab.feistel import parse_ciphertext_blocks


def show_status(system: SecureCryptoSystem) -> None:
    print(f"Initialized: {system.initialized}")
    print(f"CA public key: {system.ca.public_key}")
    for user in (system.user_a, system.user_b):
        valid = (
            system.ca.public_key is not None
            and user.certificate is not None
            and user.certificate.public_key == user.public_key
            and system.ca.verify_certificate(user.certificate, user.name)
        )
        print(f"{user.name} public key: {user.public_key}, certificate valid: {valid}")
    if system.master_key is None:
        print("Shared key not established.")
    else:
        print(f"Teaching session key: {system.master_key} (0x{system.master_key:04X})")
    print(f"Last ciphertext: {system.last_ciphertext}")


def run_demo(seed: int, message: str) -> None:
    """Display the public transcript and toy key for a repeatable example."""
    if not message.isascii():
        raise ValueError("The message must be ASCII text (codes 0 to 127)")
    system = SecureCryptoSystem(random.Random(seed))
    system.initialize_system()
    key = system.establish_shared_key()
    exchange = system.dh_result
    if exchange is None:
        raise RuntimeError("Missing exchange result")
    blocks = system.encrypt_from_a(message)
    recovered = system.decrypt_at_b(blocks)
    print("Deterministic teaching example. Do not use for secrets.")
    print(f"Seed: {seed}")
    print(f"Message: {message!r}")
    print(f"CA public key: {system.ca.public_key}")
    for user in (system.user_a, system.user_b):
        print(f"Verified: {user.certificate}")
    print(f"A: X = {exchange.a_public}, signature = {exchange.a_signature}")
    print(f"B: Y = {exchange.b_public}, signature = {exchange.b_signature}")
    print(f"Shared demo key: {key} (0x{key:04X})")
    print(f"Ciphertext blocks: {list(blocks)}")
    print(f"Recovered: {recovered!r}")
    if recovered != message:
        raise RuntimeError("Round trip failed")
    print("Round-trip success: True")


MENU = """
1. Initialize keys and certificates
2. Establish a shared key
3. Encrypt an ASCII message from A
4. Decrypt at B
5. Show current status
6. Exit"""


def main_menu() -> None:
    system = SecureCryptoSystem()
    print("Educational simulation. Do not enter secrets.")
    while True:
        try:
            print(MENU)
            choice = input("Choice: ").strip()
            if choice == "1":
                system.initialize_system()
                print("CA and users ready. Both certificates verified.")
            elif choice == "2":
                system.establish_shared_key()
                print("Both signed shares verified. A and B derived the same key.")
            elif choice in ("3", "4") and system.master_key is None:
                print("Establish the shared key first (option 2).")
            elif choice == "3":
                blocks = system.encrypt_from_a(input("ASCII message: "))
                print("Ciphertext:", ", ".join(map(str, blocks)))
            elif choice == "4":
                stored = system.last_ciphertext
                hint = " (Enter for stored blocks)" if stored else ""
                text = input(f"Comma-separated blocks{hint}: ")
                if stored is not None and not text.strip(" \t"):
                    blocks = stored
                else:
                    blocks = parse_ciphertext_blocks(text)
                print(f"Recovered: {system.decrypt_at_b(blocks)!r}")
            elif choice == "5":
                show_status(system)
            elif choice == "6":
                print("Goodbye.")
                return
            else:
                print("Choose a number from 1 to 6.")
        except (ValueError, RuntimeError) as error:
            print(f"Error: {error}")
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye.")
            return


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true", help="run a deterministic example")
    parser.add_argument("--seed", type=int, help="demo seed (default 20260704)")
    parser.add_argument("--message", help="demo ASCII message (default HELLO B)")
    args = parser.parse_args()
    if args.demo:
        try:
            run_demo(
                20260704 if args.seed is None else args.seed,
                "HELLO B" if args.message is None else args.message,
            )
        except (ValueError, RuntimeError) as error:
            parser.error(str(error))
    elif args.seed is not None or args.message is not None:
        parser.error("--seed and --message require --demo")
    else:
        main_menu()


if __name__ == "__main__":
    main()
