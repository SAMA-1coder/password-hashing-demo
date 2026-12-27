"""Show why passwords need slow, salted hashes, and create and check such hashes."""

import argparse
import getpass
import hashlib
import hmac
import secrets
import sys
import time
import unicodedata

SALT_BYTES = 16
KEY_BYTES = 32
MAX_PASSWORD_LENGTH = 1024

# Settings for new hashes, taken from the OWASP Password Storage Cheat Sheet.
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 17, 8, 1
PBKDF2_ROUNDS = 600_000

# Limits for settings read from a stored hash. Without them, an edited hash
# could make the program use huge amounts of memory or run for hours.
MAX_SCRYPT_N, MAX_SCRYPT_R, MAX_SCRYPT_P = 2 ** 17, 8, 5
MAX_PBKDF2_ROUNDS = 2_000_000
SCRYPT_MAX_MEMORY = 256 * 1024 * 1024


class PasswordError(ValueError):
    """The password cannot be used."""


class HashFormatError(ValueError):
    """The stored hash is damaged or not supported."""


def prepare(password):
    """Turn a password into bytes, the same way on every computer."""
    if not password:
        raise PasswordError("the password is empty")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordError(f"the password is longer than {MAX_PASSWORD_LENGTH} characters")
    try:
        # Letters such as e-acute can be typed in more than one form. NFKC makes them equal.
        return unicodedata.normalize("NFKC", password).encode("utf-8")
    except UnicodeEncodeError:
        raise PasswordError("the password contains characters that are not valid text") from None


# --- Unsafe methods, used only by the demo ---------------------------------

def plain_sha256(password):
    """UNSAFE for passwords: fast, and equal passwords give equal hashes."""
    return hashlib.sha256(prepare(password)).hexdigest()


def salted_sha256(password, salt):
    """UNSAFE for passwords: the salt hides equal passwords, but it is still fast."""
    return hashlib.sha256(salt + prepare(password)).hexdigest()


# --- Safe methods ----------------------------------------------------------

def scrypt_key(password, salt, n, r, p):
    return hashlib.scrypt(prepare(password), salt=salt, n=n, r=r, p=p,
                          maxmem=SCRYPT_MAX_MEMORY, dklen=KEY_BYTES)


def pbkdf2_key(password, salt, rounds):
    return hashlib.pbkdf2_hmac("sha256", prepare(password), salt, rounds, KEY_BYTES)


def hash_password(password, method="scrypt"):
    """Return one line of text that is safe to store in place of the password."""
    salt = secrets.token_bytes(SALT_BYTES)
    if method == "scrypt":
        key = scrypt_key(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
        settings = [SCRYPT_N, SCRYPT_R, SCRYPT_P]
    elif method == "pbkdf2":
        key = pbkdf2_key(password, salt, PBKDF2_ROUNDS)
        settings = [PBKDF2_ROUNDS]
    else:
        raise ValueError(f"unknown method: {method}")
    return ":".join([method, *map(str, settings), salt.hex(), key.hex()])


def read_number(text, highest):
    # isdecimal alone also accepts digits from other scripts, so check for ASCII too.
    if not (text.isascii() and text.isdecimal() and len(text) <= 10):
        raise HashFormatError("a setting is not a number")
    number = int(text)
    if not 1 <= number <= highest:
        raise HashFormatError("a setting is outside the allowed range")
    return number


def read_hex(text, length):
    try:
        data = bytes.fromhex(text)
    except ValueError:
        raise HashFormatError("the salt or key is not valid hex") from None
    if len(data) != length:
        raise HashFormatError("the salt or key has the wrong length")
    return data


def parse_hash(stored):
    """Split a stored hash into method, settings, salt and key, checking each part."""
    method, *parts = stored.strip().split(":")
    limits = {
        "scrypt": [MAX_SCRYPT_N, MAX_SCRYPT_R, MAX_SCRYPT_P],
        "pbkdf2": [MAX_PBKDF2_ROUNDS],
    }.get(method)
    if limits is None:
        raise HashFormatError("the method is not scrypt or pbkdf2")
    if len(parts) != len(limits) + 2:
        raise HashFormatError("it has the wrong number of parts")
    settings = [read_number(text, highest) for text, highest in zip(parts, limits)]
    if method == "scrypt" and (settings[0] < 2 or settings[0] & (settings[0] - 1)):
        raise HashFormatError("the scrypt cost is not a power of two")
    return method, settings, read_hex(parts[-2], SALT_BYTES), read_hex(parts[-1], KEY_BYTES)


def verify_password(password, stored):
    """Return True if the password matches the stored hash."""
    method, settings, salt, expected = parse_hash(stored)
    make_key = scrypt_key if method == "scrypt" else pbkdf2_key
    # compare_digest takes the same time wherever the first difference is.
    return hmac.compare_digest(make_key(password, salt, *settings), expected)


def needs_rehash(stored):
    """Return True if the hash was made with settings other than today's."""
    method, settings, _, _ = parse_hash(stored)
    current = {"scrypt": [SCRYPT_N, SCRYPT_R, SCRYPT_P], "pbkdf2": [PBKDF2_ROUNDS]}
    return settings != current[method]


# --- Commands --------------------------------------------------------------

def seconds_per_call(function, repeats):
    start = time.perf_counter()
    for _ in range(repeats):
        function()
    return (time.perf_counter() - start) / repeats


def shorten(text):
    return text if len(text) <= 24 else f"{text[:12]}...{text[-8:]}"


def run_demo():
    password = "sunshine-example"
    salt = secrets.token_bytes(SALT_BYTES)
    methods = [
        ("Plain SHA-256", 20_000,
         lambda: plain_sha256(password)),
        ("Salted SHA-256", 20_000,
         lambda: salted_sha256(password, secrets.token_bytes(SALT_BYTES))),
        ("PBKDF2", 3,
         lambda: pbkdf2_key(password, secrets.token_bytes(SALT_BYTES), PBKDF2_ROUNDS).hex()),
        ("scrypt", 3,
         lambda: scrypt_key(password, secrets.token_bytes(SALT_BYTES),
                            SCRYPT_N, SCRYPT_R, SCRYPT_P).hex()),
    ]

    print(f"Two users both choose the made-up password '{password}'.\n")
    print("1. What the database would hold")
    for name, _, make in methods:
        first, second = make(), make()
        note = "SAME: one cracked hash gives away both users" if first == second else "different"
        print(f"   {name:<15} {shorten(first)}  {shorten(second)}  {note}")

    print("\n2. How long one guess takes on this computer")
    timers = {
        # A fixed salt here, so that only the hashing itself is timed.
        "Plain SHA-256": methods[0][2],
        "Salted SHA-256": lambda: salted_sha256(password, salt),
        "PBKDF2": lambda: pbkdf2_key(password, salt, PBKDF2_ROUNDS),
        "scrypt": lambda: scrypt_key(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P),
    }
    for name, repeats, _ in methods:
        seconds = seconds_per_call(timers[name], repeats)
        print(f"   {name:<15} {seconds * 1000:>10.4f} ms  about {1 / seconds:>9,.0f} guesses a second")

    print("\nA salt makes equal passwords look different. A slow method makes every guess expensive.")
    print("Safe password storage needs both, which PBKDF2 and scrypt provide.")


def read_line(prompt, from_stdin):
    if not from_stdin:
        return input(prompt)
    line = sys.stdin.readline()
    if not line:
        raise EOFError
    return line.rstrip("\r\n")


def read_password(from_stdin, confirm=False):
    if from_stdin:
        return read_line("", True)
    password = getpass.getpass("Password (nothing appears while you type): ")
    if confirm and getpass.getpass("Type it again: ") != password:
        raise PasswordError("the two passwords are different")
    return password


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="compare unsafe and safe ways to store a password")
    make = commands.add_parser("hash", help="create a hash that is safe to store")
    make.add_argument("--method", choices=["scrypt", "pbkdf2"], default="scrypt")
    make.add_argument("--stdin", action="store_true", help="read the password from standard input")
    check = commands.add_parser("verify", help="check a password against a stored hash")
    check.add_argument("--stdin", action="store_true",
                       help="read the hash, then the password, from standard input")
    return parser


def main(arguments=None):
    options = build_parser().parse_args(arguments)
    try:
        if options.command == "demo":
            run_demo()
            return 0
        if options.command == "hash":
            print(hash_password(read_password(options.stdin, confirm=True), options.method))
            return 0
        stored = read_line("Stored hash: ", options.stdin)
        parse_hash(stored)  # Report a damaged hash before asking for the password.
        if not verify_password(read_password(options.stdin), stored):
            print("NO MATCH: the password is wrong")
            return 1
        print("MATCH: the password is correct")
        if needs_rehash(stored):
            print("This hash uses different settings from today's. Create a new one.")
        return 0
    except HashFormatError as error:
        print(f"Error: the stored hash cannot be used: {error}", file=sys.stderr)
    except PasswordError as error:
        print(f"Error: {error}", file=sys.stderr)
    except UnicodeDecodeError:
        print("Error: the input is not valid text", file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        print("Error: no input was given", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
