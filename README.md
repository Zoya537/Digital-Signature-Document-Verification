# Project 4: Digital Signature-Based Document Verification

## Overview
This educational Python prototype uses Ed25519 digital signatures to sign a document and verify that its exact bytes match the signed content. It supports **any file type** that Python can read as bytes, including `.txt`, `.pdf`, `.docx`, `.png`, and other files. The signature verifies the file's exact byte content; it does not edit or embed anything into the document.

## Features
- Generate an Ed25519 private/public key pair.
- Sign any selected file and save its signature separately.
- Verify a selected file against its saved signature and the project's public key.
- Individually demonstrate document tampering, signature tampering, wrong public key, and public-key substitution using the sample certificate.
- Restore the original sample certificate after the live tampering demonstration.

## Requirements
- Python 3.10 or newer recommended
- `cryptography` Python package

## Setup in VS Code
1. Extract the ZIP and open the inner `DigitalDocumentVerification_Project4` folder in VS Code.
2. Open **Terminal → New Terminal**.
3. Run:
   ```powershell
   python -m pip install -r requirements.txt
   ```
4. Run:
   ```powershell
   python main.py
   ```

If `python` is not recognized, check the Python installation and PATH. Use the same Python executable in VS Code that you use to install the package.

## Signing any document
1. Choose option **1** to generate the author's Ed25519 key pair (only needed once unless you intentionally replace the keys).
2. Choose option **2** to sign a document.
3. Enter a file path. It can be an absolute path, such as `C:\\Users\\YourName\\Documents\\report.pdf`, or a path relative to the project folder, such as `documents\\certificate.txt`.
4. The program saves the signature separately in the project's `signatures` folder. For the sample certificate it uses `signatures/certificate.sig`; for other files it creates a signature filename based on the file path.
5. Choose option **3** and enter the same document path to verify it. Press Enter instead of entering a path to use the sample certificate.
6. If the file changes after signing, verification should report `SIGNATURE INVALID`. Sign it again only if the new content is intended to be accepted.

Paths with spaces are supported; type the path normally without needing to add quotation marks. Relative paths are resolved from the project folder. The selected file is read as binary data, so the program does not need to understand the file's format and does not modify the original file when signing.

## Presentation sequence (sample certificate)
1. Option **1**: generate the author's Ed25519 key pair.
2. Option **2**: press Enter to sign the sample certificate.
3. Option **3**: press Enter to verify; expected result is `SIGNATURE VALID`.
4. Option **4**: modifies the saved sample document by appending a line. Choose option **3** and press Enter; expected result is `SIGNATURE INVALID`.
5. Option **8**: restore the original document.
6. Option **2**: press Enter to sign the restored document again.
7. Option **3**: press Enter to verify; expected result is `SIGNATURE VALID`.
8. Option **5**: modifies one byte in the sample signature. Choose option **3** and press Enter; expected result is `SIGNATURE INVALID`.
9. Option **2**: re-sign the unchanged sample document to restore a valid signature.
10. Option **6**: test verification with an unrelated temporary public key; expected result is `INVALID`.
11. Option **7**: demonstrate public-key substitution. The attacker's signature validates under the attacker's own key, but not under the author's trusted key.

Options 4 and 5 intentionally modify saved demo files. Follow the recovery steps above. Options 6 and 7 use temporary keys/data and do not replace saved keys or files.

## Security notes
- This is an academic prototype. The private key is stored unencrypted for ease of demonstration; do not use this setup to protect real documents or secrets.
- Do not share `keys/private_key.pem`.
- Ed25519 is a digital-signature scheme, not an encryption algorithm.
- The program passes document bytes directly to Ed25519. Ed25519 internally uses its prescribed SHA-512-based operations; the program does not manually calculate a SHA-256 digest.
- A valid signature applies to the supplied data and public key. It does not independently prove who owns that key or whether the document's claims are true. The public key must come from a trusted source.
- A digital signature does not provide confidentiality.

## Files
- `main.py`: application
- `requirements.txt`: dependency
- `documents/certificate.txt`: active demo document
- `documents/certificate_original.txt`: pristine copy used by option 8
- `tests/test_verification.py`: automated tests
- `keys/` and `signatures/`: generated runtime files
