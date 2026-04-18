"""
Password Strength Checker
=========================
Checks a user's password for:
  - Minimum length (8 characters)
  - At least 1 uppercase letter
  - At least 1 number (digit)
  - At least 1 special character

Concepts learned: String manipulation, re (regex) module
"""

import re
import sys

# Force UTF-8 output on Windows so emoji / Unicode prints correctly
if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
    sys.stdout.reconfigure(encoding="utf-8")


def check_password_strength(password: str) -> dict:
    """
    Analyse the password and return a report of which rules pass or fail.

    Returns a dictionary:
        {
            "length"    : bool,
            "uppercase" : bool,
            "digit"     : bool,
            "special"   : bool,
            "strong"    : bool   # True only when ALL rules pass
        }
    """
    MIN_LENGTH = 8

    results = {
        # Rule 1 – minimum length
        "length": len(password) >= MIN_LENGTH,

        # Rule 2 – at least one uppercase letter  [A-Z]
        "uppercase": bool(re.search(r"[A-Z]", password)),

        # Rule 3 – at least one digit  [0-9]
        "digit": bool(re.search(r"\d", password)),

        # Rule 4 – at least one special character  (anything not alphanumeric)
        "special": bool(re.search(r"[^A-Za-z0-9]", password)),
    }

    # Password is "Strong" only when every rule is satisfied
    results["strong"] = all([
        results["length"],
        results["uppercase"],
        results["digit"],
        results["special"],
    ])

    return results


def display_report(password: str, results: dict) -> None:
    """Print a human-readable strength report."""

    PASS_MARK = "[PASS]"
    FAIL_MARK = "[FAIL]"

    print("\n" + "=" * 42)
    print("        PASSWORD STRENGTH REPORT")
    print("=" * 42)

    print(f"  Password : {'*' * len(password)}")   # mask the password
    print("-" * 42)

    checks = [
        ("length",    "Minimum 8 characters"),
        ("uppercase", "At least 1 uppercase letter (A-Z)"),
        ("digit",     "At least 1 number (0-9)"),
        ("special",   "At least 1 special character (!@#...)"),
    ]

    for key, description in checks:
        mark = PASS_MARK if results[key] else FAIL_MARK
        print(f"  {mark}  {description}")

    print("-" * 42)

    if results["strong"]:
        print("  [STRONG]  Overall Strength : STRONG")
    else:
        failed = sum(1 for key, _ in checks if not results[key])
        print(f"  [WEAK]    Overall Strength : WEAK  ({failed} rule(s) failed)")

    print("=" * 42 + "\n")


def main():
    print("+========================================+")
    print("|      PASSWORD STRENGTH CHECKER         |")
    print("+========================================+")

    while True:
        password = input("\nEnter a password to check (or 'q' to quit): ")

        if password.lower() == "q":
            print("Goodbye! Stay secure.")
            break

        if not password:
            print("[!] Password cannot be empty. Please try again.")
            continue

        results = check_password_strength(password)
        display_report(password, results)

        # Simple one-word verdict
        verdict = "STRONG" if results["strong"] else "WEAK"
        print(f"  >> Verdict: {verdict}\n")


if __name__ == "__main__":
    main()
