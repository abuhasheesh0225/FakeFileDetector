#!/usr/bin/env python3
"""Creates 3 safe sample files to test FakeFileDetector."""

import os

os.makedirs("test_files", exist_ok=True)

# 1. Real PDF
with open("test_files/report.pdf", "wb") as f:
    f.write(b"%PDF-1.7\nSafe test PDF document.")

# 2. Real PNG
with open("test_files/logo.png", "wb") as f:
    f.write(b"\x89PNG\r\n\x1a\nSafe test PNG image.")

# 3. Fake JPG (actually starts with "MZ", the Windows EXE header)
with open("test_files/photo.jpg", "wb") as f:
    f.write(b"MZ\x90\x00Safe simulation of an EXE disguised as JPG.")

print("[OK] Created 3 test files in ./test_files/")
