# Text Encryption Tool
### Pinnacle Labs — Cybersecurity Internship Project

A production-quality Python CLI tool that encrypts and decrypts text using
three industry-standard cryptographic algorithms: **AES-256**, **DES**, and **RSA-2048**.

---

## Algorithms Implemented

| Algorithm | Type | Key Size | Security Level | Use Case |
|-----------|------|----------|---------------|----------|
| AES-256-CBC | Symmetric | 256-bit | ✅ Industry standard | Encrypting any data |
| DES-CBC | Symmetric | 56-bit | ⚠️ Legacy/insecure | Educational comparison |
| RSA-2048-OAEP | Asymmetric | 2048-bit | ✅ Industry standard | Key exchange, small messages |
| RSA+AES Hybrid | Asymmetric+Symmetric | 2048+256 bit | ✅ Best practice | Long messages (like TLS/PGP) |

---

## Project Structure

```
text_encryption_project/
├── encryptor.py       ← Core cryptographic engine
├── main.py            ← Interactive CLI application
├── test_encryptor.py  ← Unit tests (25 tests)
└── requirements.txt   ← Python dependencies
```

---

## Setup (VS Code)

**1. Open the project folder in VS Code**
```
File → Open Folder → select text_encryption_project/
```

**2. Open the integrated terminal**
```
Terminal → New Terminal  (or Ctrl + `)
```

**3. Install dependencies**
```bash
pip install -r requirements.txt
```

**4. Run the tool**
```bash
python main.py
```

**5. Run the tests**
```bash
python -m pytest test_encryptor.py -v
# or without pytest:
python test_encryptor.py
```

---

## How It Works

### AES-256-CBC (Symmetric)
- Your password is hashed with SHA-256 to produce a 256-bit key
- A random 128-bit Initialization Vector (IV) is generated for each encryption
- The plaintext is padded to the block size, then encrypted
- Output is a JSON payload with the IV and ciphertext (both base64-encoded)
- The same password + IV decrypts back to the original text

### DES-CBC (Symmetric, Legacy)
- Same pattern as AES but uses a 56-bit key
- DES was the US standard in the 1970s–90s; broken in 1999 (EFF DES Cracker)
- Included to demonstrate *why* AES replaced it (key size matters enormously)

### RSA-2048-OAEP (Asymmetric)
- Generates a public/private key pair (2048-bit)
- Public key encrypts; private key decrypts — keys are mathematically linked
- Uses OAEP padding (Optimal Asymmetric Encryption Padding) for security
- Limitation: can only encrypt ~245 bytes directly

### Hybrid RSA+AES (Real-World Pattern)
- Generates a random AES session key for each message
- Encrypts the actual data with AES (fast, handles any size)
- Encrypts the AES key with RSA (secure key exchange)
- This is exactly how TLS (HTTPS) and PGP email work

---

## Key Concepts Demonstrated

- **Symmetric vs Asymmetric encryption** trade-offs
- **CBC mode** and why a random IV prevents pattern analysis
- **Key derivation** from passwords using SHA-256
- **Padding schemes** (PKCS7 for AES/DES, OAEP for RSA)
- **Hybrid encryption** — the real-world solution to RSA's size limit
- **Base64 encoding** for safe transport of binary ciphertext

---

## Resume Talking Points

- "Implemented AES-256-CBC, DES, and RSA-2048 from scratch using Python's PyCryptodome library"
- "Built a hybrid encryption system mirroring the RSA+AES pattern used in TLS and PGP"
- "Wrote 25 unit tests covering round-trips, wrong-key failures, unicode support, and JSON serialization"
- "Demonstrated why DES was deprecated by comparing its 56-bit keyspace against AES-256"
