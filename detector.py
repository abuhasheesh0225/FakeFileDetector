#!/usr/bin/env python3
"""
FakeFileDetector - Simple Digital Forensics Tool

What it does (2 core forensic checks):
1. Checks the real file signature (Magic Bytes) vs. the file extension
   to detect spoofed/disguised files (e.g., an EXE renamed to .jpg).
2. Calculates the SHA-256 hash of each file to prove evidence integrity.

No external libraries needed (Python standard library only).
"""

import hashlib
import os
import sys

# Known Magic Bytes (first bytes of common file types)
MAGIC_BYTES = {
    b"\x89PNG\r\n\x1a\n": (".png", "PNG Image"),
    b"\xff\xd8\xff": (".jpg", "JPEG Image"),
    b"%PDF-": (".pdf", "PDF Document"),
    b"PK\x03\x04": (".zip", "ZIP / Office Archive"),
    b"MZ": (".exe", "Windows Executable (EXE)"),
    b"\x7fELF": (".elf", "Linux Executable (ELF)"),
}


def get_sha256(file_path):
    """Calculate SHA-256 hash to verify the file was not modified."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            sha256.update(chunk)
    return sha256.hexdigest()


def check_file(file_path):
    """Compare real file header (Magic Bytes) with its file extension."""
    with open(file_path, "rb") as f:
        header = f.read(16)

    ext = os.path.splitext(file_path)[1].lower()
    detected_ext = None
    detected_name = "Unknown / Text"

    for signature, (real_ext, name) in MAGIC_BYTES.items():
        if header.startswith(signature):
            detected_ext = real_ext
            detected_name = name
            break

    # Check if the extension matches the real content
    # Note: .jpeg is valid for JPEG; .docx/.xlsx/.pptx are ZIP archives internally
    valid_aliases = {
        ".jpg": {".jpg", ".jpeg"},
        ".zip": {".zip", ".docx", ".xlsx", ".pptx", ".jar"},
    }
    allowed = valid_aliases.get(detected_ext, {detected_ext})

    is_spoofed = detected_ext is not None and ext not in allowed
    file_hash = get_sha256(file_path)

    return {
        "name": os.path.basename(file_path),
        "extension": ext or "(none)",
        "real_type": detected_name,
        "spoofed": is_spoofed,
        "sha256": file_hash,
    }


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 detector.py <folder_path>")
        sys.exit(1)

    folder = sys.argv[1]
    if not os.path.isdir(folder):
        print(f"Error: '{folder}' is not a valid folder.")
        sys.exit(1)

    print(f"\nScanning folder: {folder}")
    print("=" * 65)

    spoofed_count = 0
    total = 0

    for filename in sorted(os.listdir(folder)):
        path = os.path.join(folder, filename)
        if not os.path.isfile(path):
            continue

        total += 1
        result = check_file(path)
        status = "[!] FAKE / SPOOFED" if result["spoofed"] else "[OK]"
        if result["spoofed"]:
            spoofed_count += 1

        print(f"{status} {result['name']}")
        print(f"     Extension : {result['extension']} | Real Type: {result['real_type']}")
        print(f"     SHA-256   : {result['sha256']}\n")

    print("=" * 65)
    print(f"Done! Total files: {total} | Spoofed files detected: {spoofed_count}\n")


if __name__ == "__main__":
    main()
