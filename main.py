"""
Project 4: Digital Signature-Based Document Verification
Algorithm: Ed25519
Library: cryptography

Run with: python main.py

Presentation note:
- Options 4 and 5 deliberately alter saved demo files so you can show
  verification failing in front of your staff.
- After option 4, use option 8 to restore the original document, then option 2
  to create a fresh signature.
- After option 5, use option 2 to create a fresh signature again.
- Options 6 and 7 use temporary keys/data and do not replace the saved public key.
"""

from pathlib import Path
import hashlib
import shutil

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent
DOCUMENTS_DIR = ROOT / "documents"
KEYS_DIR = ROOT / "keys"
SIGNATURES_DIR = ROOT / "signatures"

DOCUMENT_PATH = DOCUMENTS_DIR / "certificate.txt"
ORIGINAL_DOCUMENT_PATH = DOCUMENTS_DIR / "certificate_original.txt"
PRIVATE_KEY_PATH = KEYS_DIR / "private_key.pem"
PUBLIC_KEY_PATH = KEYS_DIR / "public_key.pem"
SIGNATURE_PATH = SIGNATURES_DIR / "certificate.sig"


def ensure_folders():
    DOCUMENTS_DIR.mkdir(exist_ok=True)
    KEYS_DIR.mkdir(exist_ok=True)
    SIGNATURES_DIR.mkdir(exist_ok=True)

    # Keep a pristine copy to restore after the live tampering demonstration.
    if ORIGINAL_DOCUMENT_PATH.exists():
        if not DOCUMENT_PATH.exists():
            shutil.copyfile(ORIGINAL_DOCUMENT_PATH, DOCUMENT_PATH)
    elif DOCUMENT_PATH.exists():
        shutil.copyfile(DOCUMENT_PATH, ORIGINAL_DOCUMENT_PATH)


def load_private_key(path=PRIVATE_KEY_PATH):
    with open(path, "rb") as key_file:
        return serialization.load_pem_private_key(key_file.read(), password=None)


def load_public_key(path=PUBLIC_KEY_PATH):
    with open(path, "rb") as key_file:
        return serialization.load_pem_public_key(key_file.read())


def generate_keys():
    if PRIVATE_KEY_PATH.exists() or PUBLIC_KEY_PATH.exists():
        answer = input(
            "A key file already exists. Replace the existing demo keys? (y/n): "
        ).strip().lower()
        if answer != "y":
            print("Key generation cancelled. Existing keys were kept.")
            return

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    PRIVATE_KEY_PATH.write_bytes(private_pem)
    PUBLIC_KEY_PATH.write_bytes(public_pem)

    print("\nEd25519 key pair generated successfully.")
    print(f"Private key: {PRIVATE_KEY_PATH.relative_to(ROOT)}")
    print(f"Public key : {PUBLIC_KEY_PATH.relative_to(ROOT)}")
    print("Keep the private key secret. Verification uses the trusted public key.")


def resolve_document_path(raw_path, default=DOCUMENT_PATH):
    """Resolve a user-supplied path; blank input selects the demo certificate."""
    raw_path = raw_path.strip()
    if not raw_path:
        return default

    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute():
        candidate = ROOT / candidate
    return candidate.resolve()


def signature_path_for(document_path):
    """Return a stable signature path for a document, avoiding same-name collisions."""
    document_path = Path(document_path).resolve()
    if document_path == DOCUMENT_PATH.resolve():
        return SIGNATURE_PATH

    path_id = hashlib.sha256(str(document_path).encode("utf-8")).hexdigest()[:12]
    return SIGNATURES_DIR / f"{document_path.name}.{path_id}.sig"


def ask_for_document_path(action):
    print(f"Enter the document path to {action}.")
    print("You can enter an absolute path or a path relative to this project folder.")
    print(f"Press Enter to use the demo file: {DOCUMENT_PATH.relative_to(ROOT)}")
    raw_path = input("Document path: ")
    return resolve_document_path(raw_path)


def sign_document():
    document_path = ask_for_document_path("sign")
    if not document_path.is_file():
        print("Document not found. Check the path and try again.")
        return
    if not PRIVATE_KEY_PATH.exists():
        print("Private key not found. Choose option 1 first.")
        return

    document_bytes = document_path.read_bytes()
    private_key = load_private_key()
    signature = private_key.sign(document_bytes)
    signature_path = signature_path_for(document_path)
    signature_path.parent.mkdir(parents=True, exist_ok=True)
    signature_path.write_bytes(signature)

    print("\nDocument signed successfully.")
    print(f"Document : {document_path}")
    print(f"Signature: {signature_path.relative_to(ROOT) if signature_path.is_relative_to(ROOT) else signature_path}")
    print(f"Document size: {len(document_bytes)} bytes")
    print(f"Signature size: {len(signature)} bytes (Ed25519 signature size is fixed).")


def verify_bytes(document_bytes, signature, public_key):
    try:
        public_key.verify(signature, document_bytes)
        return True
    except InvalidSignature:
        return False


def verify_document():
    document_path = ask_for_document_path("verify")
    signature_path = signature_path_for(document_path)
    missing = []
    if not document_path.is_file():
        missing.append(str(document_path))
    if not signature_path.is_file():
        missing.append(str(signature_path))
    if not PUBLIC_KEY_PATH.is_file():
        missing.append(str(PUBLIC_KEY_PATH))

    if missing:
        print("Cannot verify. Missing file(s): " + ", ".join(missing))
        print("Generate keys and sign this document first.")
        return

    document_bytes = document_path.read_bytes()
    signature = signature_path.read_bytes()
    public_key = load_public_key()

    if verify_bytes(document_bytes, signature, public_key):
        print("\nRESULT: SIGNATURE VALID")
        print("The signature is valid for these document bytes and this public key.")
        print("This alone does not prove the document's claims are true.")
    else:
        print("\nRESULT: SIGNATURE INVALID")
        print("The document, signature, or public key does not match the signing setup.")


def test_document_tampering():
    """Alter the saved demo document so option 3 can visibly reject it."""
    if not DOCUMENT_PATH.exists() or not SIGNATURE_PATH.exists() or not PUBLIC_KEY_PATH.exists():
        print("Generate keys and sign the document first (options 1 and 2).")
        return

    with open(DOCUMENT_PATH, "ab") as document_file:
        document_file.write(b"\n[TAMPERING DEMONSTRATION: CONTENT MODIFIED]\n")

    print("\nThe saved demo document has been modified by appending a test line.")
    print("Now choose option 3: verification should report SIGNATURE INVALID.")
    print("After the demonstration, choose option 8 to restore the original document,")
    print("then option 2 to sign the restored document again.")


def test_signature_tampering():
    """Alter the saved signature file so option 3 can visibly reject it."""
    if not DOCUMENT_PATH.exists() or not SIGNATURE_PATH.exists() or not PUBLIC_KEY_PATH.exists():
        print("Generate keys and sign the document first (options 1 and 2).")
        return

    signature = bytearray(SIGNATURE_PATH.read_bytes())
    if not signature:
        print("Signature file is empty; sign the document again first.")
        return

    signature[0] ^= 1
    SIGNATURE_PATH.write_bytes(bytes(signature))

    print("\nThe saved signature file has been modified by changing one byte.")
    print("Now choose option 3: verification should report SIGNATURE INVALID.")
    print("To recover, choose option 2 to sign the current document again.")


def test_wrong_public_key():
    """Try the saved document/signature with a temporary unrelated public key."""
    if not DOCUMENT_PATH.exists() or not SIGNATURE_PATH.exists():
        print("Sign the document first (option 2).")
        return

    document = DOCUMENT_PATH.read_bytes()
    signature = SIGNATURE_PATH.read_bytes()
    unrelated_private_key = Ed25519PrivateKey.generate()
    unrelated_public_key = unrelated_private_key.public_key()

    result = verify_bytes(document, signature, unrelated_public_key)
    print("\n--- Wrong public key test ---")
    print(f"Verification with an unrelated public key: {'VALID' if result else 'INVALID'}")
    print("Expected: INVALID")
    print("The saved author's public key was not replaced.")


def test_public_key_substitution():
    """
    Demonstrate why a verifier must trust the author's public key.
    Attacker signs attacker-modified data using their own key.
    """
    if not DOCUMENT_PATH.exists() or not PUBLIC_KEY_PATH.exists():
        print("Restore the document and generate the author's key pair first.")
        return

    original_document = DOCUMENT_PATH.read_bytes()
    trusted_author_public_key = load_public_key()

    attacker_private_key = Ed25519PrivateKey.generate()
    attacker_public_key = attacker_private_key.public_key()

    attacker_document = original_document + b"\n[UNAUTHORIZED CHANGE BY ATTACKER]\n"
    attacker_signature = attacker_private_key.sign(attacker_document)

    succeeds_with_attacker_key = verify_bytes(
        attacker_document, attacker_signature, attacker_public_key
    )
    succeeds_with_author_key = verify_bytes(
        attacker_document, attacker_signature, trusted_author_public_key
    )

    print("\n--- Public-key substitution demonstration ---")
    print(
        "Attacker's modified document checked with attacker's supplied key: "
        f"{'VALID' if succeeds_with_attacker_key else 'INVALID'} (expected VALID)"
    )
    print(
        "Same document/signature checked with author's trusted key: "
        f"{'VALID' if succeeds_with_author_key else 'INVALID'} (expected INVALID)"
    )
    print(
        "Lesson: a signature is verified against a key; the application must "
        "obtain the author's public key from a trusted source."
    )
    print("This demonstration uses temporary data and does not overwrite saved keys/files.")


def restore_original_document():
    if not ORIGINAL_DOCUMENT_PATH.exists():
        print("Original demo document backup is missing.")
        return

    shutil.copyfile(ORIGINAL_DOCUMENT_PATH, DOCUMENT_PATH)
    print("\nOriginal demo document restored.")
    print("Important: if you changed the document or signature, choose option 2")
    print("to create a fresh signature before verifying the restored document.")


def show_menu():
    print("\n================================================")
    print(" DIGITAL SIGNATURE-BASED DOCUMENT VERIFICATION")
    print(" Algorithm: Ed25519")
    print("================================================")
    print("1. Generate Ed25519 key pair")
    print("2. Sign any document (Enter for demo certificate)")
    print("3. Verify any document (Enter for demo certificate)")
    print("4. Test document tampering (changes saved demo document)")
    print("5. Test signature tampering (changes saved signature)")
    print("6. Test wrong public key (temporary key)")
    print("7. Demonstrate public-key substitution (temporary data)")
    print("8. Restore original demo document")
    print("9. Exit")


def main():
    ensure_folders()

    while True:
        show_menu()
        choice = input("Enter your choice (1-9): ").strip()

        if choice == "1":
            generate_keys()
        elif choice == "2":
            sign_document()
        elif choice == "3":
            verify_document()
        elif choice == "4":
            test_document_tampering()
        elif choice == "5":
            test_signature_tampering()
        elif choice == "6":
            test_wrong_public_key()
        elif choice == "7":
            test_public_key_substitution()
        elif choice == "8":
            restore_original_document()
        elif choice == "9":
            print("Exiting project. Thank you.")
            break
        else:
            print("Invalid choice. Please enter a number from 1 to 9.")


if __name__ == "__main__":
    main()
