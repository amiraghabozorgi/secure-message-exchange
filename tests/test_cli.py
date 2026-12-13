import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "secure_crypto_system.py"


def run_cli(*args, stdin=""):
    return subprocess.run(
        [sys.executable, "-B", "-S", str(SCRIPT), *args],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=10,
    )


class ConsoleTests(unittest.TestCase):
    def test_demo(self):
        result = run_cli("--demo", "--seed", "20260704", "--message", "HELLO B")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, run_cli("--demo").stdout)
        self.assertIn("Shared demo key: 54357 (0xD455)", result.stdout)
        self.assertIn("[58560, 21463, 44115, 33842]", result.stdout)
        self.assertIn("Round-trip success: True", result.stdout)

    def test_bad_arguments(self):
        for args in (("--seed", "2"), ("--demo", "--message", "é"), ("--demo", "--seed", "x")):
            result = run_cli(*args)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("Traceback", result.stderr)

    def test_menu_round_trip(self):
        result = run_cli(stdin="1\n2\n3\nHi\n4\n\n5\n6\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Recovered: 'Hi'", result.stdout)
        self.assertIn("certificate valid: True", result.stdout)
        self.assertIn("Teaching session key:", result.stdout)
        self.assertIn("Goodbye.", result.stdout)
        self.assertNotIn("Error:", result.stdout)

    def test_invalid_order_bad_input_and_eof(self):
        result = run_cli(stdin="9\n2\n3\n1\n2\n4\n1,,2\n3\nok\n4\n\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        for message in ("Choose a number", "Initialize the system", "Establish the shared key",
                        "Block 2", "Recovered: 'ok'", "Goodbye."):
            self.assertIn(message, result.stdout)

    def test_demo_escapes_control_characters(self):
        result = run_cli("--demo", "--message", "A\x1bB")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("\x1b", result.stdout)
