"""
Password Hashing Utility for Secured Remote Desktop Controller
===============================================================

Generates bcrypt password hashes for use with the server.

Usage:
    python hash_password.py

The generated hash should be set as the RDC_PASSWORD_HASH
environment variable (or in your .env file).

bcrypt properties:
- Adaptive cost factor (12 rounds = ~250ms per hash)
- Built-in random salt (prevents rainbow table attacks)
- Designed to resist GPU/ASIC brute-force attacks
"""

import sys

import bcrypt


def main():
    """Interactive password hashing utility."""
    print("=" * 50)
    print("  Secured RDC — Password Hash Generator")
    print("  Algorithm: bcrypt (12 rounds)")
    print("=" * 50)
    print()

    # Use getpass for hidden input; fall back to input() if unavailable
    try:
        import getpass

        password = getpass.getpass("Enter password: ")
        confirm = getpass.getpass("Confirm password: ")
    except Exception:
        password = input("Enter password: ")
        confirm = input("Confirm password: ")

    if password != confirm:
        print("\n❌ Passwords do not match!")
        sys.exit(1)

    if len(password) < 8:
        print("\n⚠️  Warning: Password is less than 8 characters.")
        print("   A strong password should be at least 12 characters")
        print("   with a mix of upper/lower case, digits, and symbols.")

    print("\n⏳ Hashing password (this may take a moment)...")
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))

    print(f"\n✅ bcrypt hash generated (12 rounds):")
    print(f"   {hashed.decode()}")
    print()
    print("Set this as an environment variable:")
    print(f"   set RDC_PASSWORD_HASH={hashed.decode()}")
    print()
    print("Or add to your .env file:")
    print(f"   RDC_PASSWORD_HASH={hashed.decode()}")


if __name__ == "__main__":
    main()
