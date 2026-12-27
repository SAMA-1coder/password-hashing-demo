# Password Hashing Demo

[![tests](../../actions/workflows/tests.yml/badge.svg)](../../actions/workflows/tests.yml)

A small Python tool that shows **why passwords need slow, salted hashes**, and that creates and checks such hashes. Websites should never store passwords themselves. They store a hash, so that a stolen database does not give the passwords away. The kind of hash decides how well that works.

## What it compares

| Method | Salted | Slow | Suitable for passwords |
| --- | --- | --- | --- |
| Plain SHA-256 | No | No | No |
| Salted SHA-256 | Yes | No | No |
| PBKDF2 (600,000 rounds of HMAC-SHA-256) | Yes | Yes | Yes |
| scrypt (N=131072, r=8, p=1) | Yes | Yes, and it needs about 128 MB of memory | Yes |

- A **salt** is a random value stored next to the hash. It gives two users with the same password different hashes.
- A **slow** method costs the website a fraction of a second at login, but it costs an attacker that much for every guess.

The settings come from the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).

## How to run

Python 3.10 or newer, no extra packages. On Windows, use `py` in place of `python`.

| Command | What it does |
| --- | --- |
| `python password_hashing_demo.py demo` | Compare the four methods using a made-up password |
| `python password_hashing_demo.py hash` | Ask for a password and print a hash that is safe to store |
| `python password_hashing_demo.py verify` | Ask for a stored hash and a password, and say whether they match |

`hash` uses scrypt. Add `--method pbkdf2` to use PBKDF2. With `--stdin`, `hash` and `verify` read their input from standard input, one item per line. There is no option to put a password in the command itself, because commands are saved in the terminal's history.

| Exit code | Meaning |
| --- | --- |
| `0` | It worked, and for `verify` the password matches |
| `1` | The password does not match |
| `2` | The input or an option is not valid |

## Example output

The times depend on the computer.

```
$ python password_hashing_demo.py demo
Two users both choose the made-up password 'sunshine-example'.

1. What the database would hold
   Plain SHA-256   4da4535b0ff5...d9a6da42  4da4535b0ff5...d9a6da42  SAME: one cracked hash gives away both users
   Salted SHA-256  3b5fce394f9c...7c07503e  b53df300126f...dbe1255f  different
   PBKDF2          3f7badfb69f9...eb3da8cf  b94c15759713...7fe516cc  different
   scrypt          d4b7cde01df0...243fe49b  e10b8994eba1...a74bfc68  different

2. How long one guess takes on this computer
   Plain SHA-256       0.0017 ms  about   601,153 guesses a second
   Salted SHA-256      0.0017 ms  about   574,452 guesses a second
   PBKDF2            210.2728 ms  about         5 guesses a second
   scrypt            286.9633 ms  about         3 guesses a second

A salt makes equal passwords look different. A slow method makes every guess expensive.
Safe password storage needs both, which PBKDF2 and scrypt provide.
```

Creating a hash of the made-up password `plum-Orbit-93`, then checking it:

```
$ printf 'plum-Orbit-93\n' | python password_hashing_demo.py hash --stdin
scrypt:131072:8:1:369d9a02d031130ba4e256604ad16329:187df17efea52615c5a979861711590d7d70dd5911bedb76c8031a2a4e8fb53a

$ python password_hashing_demo.py verify
Stored hash: scrypt:131072:8:1:369d9a02d031130ba4e256604ad16329:187df17efea52615c5a979861711590d7d70dd5911bedb76c8031a2a4e8fb53a
Password (nothing appears while you type):
MATCH: the password is correct
```

The stored line holds the method, its settings, the salt and the hash. Keeping the settings there means they can be raised later without breaking old hashes. `verify` says when a hash was made with different settings.

## Safety details

- Salts come from Python's `secrets` module, and a new one is made for every hash.
- Hashes are compared with `hmac.compare_digest`, so the time taken does not hint at how much was right.
- Settings read from a stored hash have upper limits. An edited hash cannot make the tool use huge amounts of memory or run for hours.
- Passwords are never printed or saved. The only password shown is the made-up one in the demo.

## Limits

- This is for learning. In a real application, use the password storage built into your framework, or a maintained library with Argon2id, which OWASP recommends first. Argon2id is not in Python's standard library.
- The guess rates are for one processor core running Python. Attackers with graphics cards are far faster, above all against plain and salted SHA-256.
- A good hash cannot save a weak password. Common passwords are guessed first, even when each guess is slow.
- The stored format is this tool's own and does not work with other software.
- A stored hash is still sensitive. Do not publish hashes of real passwords.

## Run the tests

```
python -m unittest -v
```

The tests compare the results with published values from [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914). They also run on GitHub Actions for Python 3.10 and 3.13.
