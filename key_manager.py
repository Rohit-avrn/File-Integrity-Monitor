
import secrets
from pathlib import Path

# Store the key outside the project directory
KEY_PATH = Path.home() / ".fim_secret_key"


def generate_key():
    if KEY_PATH.exists():
        print("Secret key already exists.")
        return

    key = secrets.token_bytes(32)

    KEY_PATH.write_bytes(key)

    print("Secret key generated successfully!")
    print(f"Key location: {KEY_PATH}")


if __name__ == "__main__":
    generate_key()
