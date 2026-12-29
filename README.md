# FakeFileDetector

A simple Digital Forensics tool written in Python that detects **spoofed file extensions** using **Magic Bytes** and computes **SHA-256 hashes** for evidence integrity.

## Why This Matters in Digital Forensics
Attackers often rename dangerous files (for example, renaming a Windows `.exe` file to `.jpg` or `.pdf`) to hide their true nature. Looking only at the filename is not reliable in forensic investigations.

## How It Works
1. **Magic Bytes Check:** Reads the first few bytes (header signature) of each file and compares it against the file extension.
2. **SHA-256 Hash:** Calculates a unique fingerprint for each file to support Chain of Custody (proving the evidence has not been altered).

## Usage

```bash
# 1. Create safe demo files (2 real, 1 spoofed)
python3 make_demo.py

# 2. Run the detector
python3 detector.py test_files
```

## Example Output

```text
[OK] logo.png
     Extension : .png | Real Type: PNG Image
     SHA-256   : ...

[!] FAKE / SPOOFED photo.jpg
     Extension : .jpg | Real Type: Windows Executable (EXE)
     SHA-256   : ...

[OK] report.pdf
     Extension : .pdf | Real Type: PDF Document
     SHA-256   : ...
```

## Requirements
- Python 3.8+ (no external libraries needed)
