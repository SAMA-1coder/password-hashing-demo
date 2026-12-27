import contextlib
import hashlib
import io
import unittest
from unittest import mock

import password_hashing_demo as demo

SALT = bytes(range(16))
PASSWORD = "plum-Orbit-93"


def quick_scrypt(password=PASSWORD, n=2):
    """A stored hash with a tiny cost, so that the tests run quickly."""
    key = demo.scrypt_key(password, SALT, n, 8, 1)
    return f"scrypt:{n}:8:1:{SALT.hex()}:{key.hex()}"


def run(arguments, stdin=""):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch("sys.stdin", io.StringIO(stdin)), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = demo.main(arguments)
    return code, out.getvalue(), err.getvalue()


class UnsafeMethodTests(unittest.TestCase):
    def test_plain_hash_is_the_same_for_equal_passwords(self):
        self.assertEqual(demo.plain_sha256("abc"), hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(demo.plain_sha256("abc"), demo.plain_sha256("abc"))

    def test_salt_changes_the_hash(self):
        self.assertNotEqual(demo.salted_sha256("abc", b"one"), demo.salted_sha256("abc", b"two"))


class HashTests(unittest.TestCase):
    def test_known_scrypt_result(self):
        # From RFC 7914, section 12. The tool keeps the first 32 bytes.
        key = demo.scrypt_key("password", b"NaCl", 1024, 8, 16)
        self.assertEqual(key.hex(), "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162")

    def test_known_pbkdf2_result(self):
        # From RFC 7914, section 11. The tool keeps the first 32 bytes.
        key = demo.pbkdf2_key("passwd", b"salt", 1)
        self.assertEqual(key.hex(), "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc")

    def test_both_methods_round_trip(self):
        for method in ("scrypt", "pbkdf2"):
            with self.subTest(method=method):
                stored = demo.hash_password(PASSWORD, method)
                self.assertTrue(stored.startswith(method + ":"))
                self.assertNotIn(PASSWORD, stored)
                self.assertTrue(demo.verify_password(PASSWORD, stored))
                self.assertFalse(demo.verify_password(PASSWORD + "x", stored))
                self.assertFalse(demo.needs_rehash(stored))

    def test_equal_passwords_get_different_hashes(self):
        with mock.patch.object(demo, "SCRYPT_N", 2):
            self.assertNotEqual(demo.hash_password(PASSWORD), demo.hash_password(PASSWORD))

    def test_unknown_method(self):
        with self.assertRaises(ValueError):
            demo.hash_password(PASSWORD, "md5")

    def test_old_settings_need_a_new_hash(self):
        self.assertTrue(demo.needs_rehash(quick_scrypt()))

    def test_two_forms_of_the_same_letter_match(self):
        self.assertTrue(demo.verify_password("cafe\u0301", quick_scrypt("caf\u00e9")))


class PasswordTests(unittest.TestCase):
    def test_bad_passwords_are_refused(self):
        for password in ("", "x" * 1025, "bad\udcff"):
            with self.subTest(password=password[:5]), self.assertRaises(demo.PasswordError):
                demo.prepare(password)

    def test_longest_password_is_allowed(self):
        self.assertEqual(len(demo.prepare("x" * 1024)), 1024)


class StoredHashTests(unittest.TestCase):
    def test_damaged_or_hostile_hashes_are_refused(self):
        salt, key = "00" * 16, "00" * 32
        bad = [
            "", "nonsense", "md5:1:aa:bb",
            f"scrypt:2:8:{salt}:{key}",             # a part is missing
            f"scrypt:2:8:1:{salt}:{key}:extra",     # one part too many
            f"scrypt:3:8:1:{salt}:{key}",           # not a power of two
            f"scrypt:1:8:1:{salt}:{key}",
            f"scrypt:1073741824:8:1:{salt}:{key}",  # would need a terabyte
            f"scrypt:2:9:1:{salt}:{key}",
            f"scrypt:2:8:6:{salt}:{key}",
            f"scrypt:2:8:0:{salt}:{key}",
            f"pbkdf2:9999999999:{salt}:{key}",      # would run for a very long time
            f"pbkdf2:-1:{salt}:{key}",
            f"pbkdf2:\u0661:{salt}:{key}",          # a digit from another script
            f"pbkdf2:{'9' * 5000}:{salt}:{key}",
            f"pbkdf2:1:zz:{key}",
            f"pbkdf2:1:{salt}:00",
            f"pbkdf2:1::{key}",
        ]
        for stored in bad:
            with self.subTest(stored=stored[:40]), self.assertRaises(demo.HashFormatError):
                demo.verify_password(PASSWORD, stored)

    def test_changed_key_does_not_match(self):
        stored = quick_scrypt()
        last = "0" if stored[-1] != "0" else "1"
        self.assertFalse(demo.verify_password(PASSWORD, stored[:-1] + last))


class CommandTests(unittest.TestCase):
    def test_hash_then_verify(self):
        code, out, _ = run(["hash", "--method", "pbkdf2", "--stdin"], PASSWORD + "\n")
        self.assertEqual(code, 0)
        code, answer, _ = run(["verify", "--stdin"], out + PASSWORD + "\r\n")
        self.assertEqual((code, answer), (0, "MATCH: the password is correct\n"))

    def test_wrong_password(self):
        code, out, err = run(["verify", "--stdin"], quick_scrypt() + "\nwrong-guess\n")
        self.assertEqual(code, 1)
        self.assertIn("NO MATCH", out)
        self.assertNotIn("wrong-guess", out + err)

    def test_old_settings_are_reported(self):
        code, out, _ = run(["verify", "--stdin"], quick_scrypt() + f"\n{PASSWORD}\n")
        self.assertEqual(code, 0)
        self.assertIn("Create a new one", out)

    def test_errors_use_exit_code_2(self):
        cases = [
            (["hash", "--stdin"], ""),
            (["hash", "--stdin"], "\n"),
            (["verify", "--stdin"], "broken\npassword\n"),
            (["verify", "--stdin"], quick_scrypt() + "\n"),
        ]
        for arguments, stdin in cases:
            with self.subTest(arguments=arguments, stdin=stdin[:10]):
                code, out, err = run(arguments, stdin)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("Error", err)

    def test_typed_passwords_must_be_the_same(self):
        with mock.patch("getpass.getpass", side_effect=["one", "two"]):
            code, _, err = run(["hash"])
        self.assertEqual(code, 2)
        self.assertIn("different", err)

    def test_demo_shows_equal_and_different_hashes(self):
        with mock.patch.multiple(demo, SCRYPT_N=2, PBKDF2_ROUNDS=1):
            code, out, _ = run(["demo"])
        self.assertEqual(code, 0)
        self.assertEqual(out.count("SAME"), 1)
        self.assertEqual(out.count("different"), 3 + 1)  # three rows and the closing line


if __name__ == "__main__":
    unittest.main()
