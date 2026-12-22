
import hashlib
import hmac
from pathlib import Path

# Secret key location
KEY_PATH = Path.home() / ".fim_secret_key"

# Baseline location
BASELINE_PATH = Path("data/baseline.json")

# Signature location
SIGNATURE_PATH = Path("data/baseline.sig")


def load_secret_key():
    if not KEY_PATH.exists():
        raise FileNotFoundError("Secret key not found.")

    return KEY_PATH.read_bytes()


def generate_signature():
    key = load_secret_key()

    if not BASELINE_PATH.exists():
        raise FileNotFoundError("Baseline file not found.")

    baseline_data = BASELINE_PATH.read_bytes()

    signature = hmac.new(
        key,
        baseline_data,
        hashlib.sha256
    ).hexdigest()

    SIGNATURE_PATH.parent.mkdir(parents=True, exist_ok=True)
    SIGNATURE_PATH.write_text(signature, encoding="utf-8")

    print("Baseline HMAC signature generated successfully!")


def verify_signature():
    key = load_secret_key()

    if not BASELINE_PATH.exists():
        raise FileNotFoundError("Baseline file not found.")

    if not SIGNATURE_PATH.exists():
        raise FileNotFoundError("Baseline signature not found.")

    baseline_data = BASELINE_PATH.read_bytes()

    stored_signature = SIGNATURE_PATH.read_text(
        encoding="utf-8"
    ).strip()

    calculated_signature = hmac.new(
        key,
        baseline_data,
        hashlib.sha256
    ).hexdigest()

    if hmac.compare_digest(
        stored_signature,
        calculated_signature
    ):
        print("[OK] Baseline integrity verified.")
        return True

    print("[WARNING] Baseline tampering detected!")
    return False


if __name__ == "__main__":
    generate_signature()
    verify_signature()
