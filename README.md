# 🔒 Secured Remote Desktop Controller

A Python-based remote desktop control system with **enterprise-grade security** — featuring TLS transport encryption, X25519 ECDH key exchange, AES-256-GCM authenticated encryption, bcrypt authentication, rate limiting, session management, and comprehensive audit logging.

Built as a cybersecurity portfolio project demonstrating defense-in-depth architecture across nine security layers.

---

## 📋 Table of Contents

- [Security Architecture](#-security-architecture)
- [Features](#-features)
- [Cryptographic Design](#-cryptographic-design)
- [Project Structure](#-project-structure)
- [Prerequisites](#-prerequisites)
- [Installation](#-installation)
- [Usage](#-usage)
- [Configuration](#-configuration)
- [Security Mechanisms Deep Dive](#-security-mechanisms-deep-dive)
- [Threat Model & Mitigations](#-threat-model--mitigations)
- [Technologies Used](#-technologies-used)
- [Disclaimer](#-disclaimer)

---

## 🛡️ Security Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                     SECURITY LAYER STACK                             │
├──────────────────────────────────────────────────────────────────────┤
│  Layer 9 │ Structured Audit Logging       │ Incident response       │
│  Layer 8 │ Input Validation Whitelist     │ Injection prevention    │
│  Layer 7 │ JSON Serialization             │ RCE prevention (no pkl) │
│  Layer 6 │ Session Tokens + Timeout       │ Session management      │
│  Layer 5 │ Rate Limiting + IP Whitelist   │ Access control          │
│  Layer 4 │ bcrypt Password Verification   │ Brute-force resistant   │
│  Layer 3 │ AES-256-GCM Encryption         │ Authenticated encrypt.  │
│  Layer 2 │ X25519 ECDH Key Exchange       │ Forward secrecy         │
│  Layer 1 │ TLS 1.2+ Transport             │ Channel encryption      │
├──────────────────────────────────────────────────────────────────────┤
│                        TCP/IP Network                                │
└──────────────────────────────────────────────────────────────────────┘
```

---

## ✨ Features

| Feature | Description |
|---|---|
| 🖥️ **Real-Time Screen Streaming** | JPEG-encoded frames at ~30 FPS with zlib compression |
| 🖱️ **Remote Mouse Control** | Encrypted mouse movement and click forwarding |
| ⌨️ **Remote Keyboard Control** | Encrypted keystroke forwarding with key whitelist |
| 🔐 **TLS 1.2+ Transport** | Certificate-based server authentication (self-signed PKI) |
| 🔑 **ECDH Key Exchange** | X25519 ephemeral keys for per-session forward secrecy |
| 🛡️ **AES-256-GCM** | Authenticated encryption (confidentiality + integrity) |
| 🔒 **bcrypt Authentication** | 12-round password hashing resistant to GPU attacks |
| ⏱️ **Rate Limiting** | IP-based lockout after configurable failed attempts |
| 📋 **IP Whitelisting** | Optional network access control |
| 👁️ **Role-Based Access** | `full` control vs. `view_only` permissions |
| 🎫 **Session Management** | Cryptographic tokens with inactivity timeout |
| 💓 **Session Heartbeat** | Periodic keep-alive with automatic expiry |
| 📝 **Audit Logging** | Three-tier logging (console, debug file, security audit) |
| 🚫 **No Pickle** | JSON serialization prevents deserialization RCE (CWE-502) |
| ✅ **Input Validation** | Whitelist-only key/mouse event execution |

---

## 🔐 Cryptographic Design

### Connection Flow

```
 CLIENT                                            SERVER
   │                                                  │
   │──────────── TLS 1.2+ Handshake ─────────────────▶│  (Server cert verified against CA)
   │◀─────────── TLS Established ─────────────────────│
   │                                                  │
   │◀──────── DH_PUBLIC_KEY (server ephemeral) ───────│  X25519 ECDH
   │──────── DH_PUBLIC_KEY (client ephemeral) ────────▶│  Shared Secret → HKDF
   │                                                  │  → AES-256 Key + HMAC Key
   │                                                  │
   │── AUTH_REQUEST {password, mode} [AES-GCM] ──────▶│  Password verified via bcrypt
   │◀── AUTH_RESULT {token, perms}   [AES-GCM] ──────│  Session token (256-bit random)
   │                                                  │
   │◀──── FRAME_DATA [JPEG→zlib→AES-GCM] ────────────│  Encrypted screen stream
   │──── CONTROL_INPUT [JSON→AES-GCM] ───────────────▶│  Encrypted input events
   │──── HEARTBEAT [AES-GCM] ◄──── every 30s ────────▶│  Session keep-alive
   │                                                  │
   │──── SESSION_END [AES-GCM] ──────────────────────▶│  Clean termination
   │                                                  │
```

### Key Derivation

```
ECDH Shared Secret (32 bytes)
    │
    ├── HKDF-SHA256(info="secured-rdc-aes-256-gcm-key-v1") → AES-256 Key
    │
    └── HKDF-SHA256(info="secured-rdc-hmac-sha256-key-v1") → HMAC-SHA256 Key
```

### Message Wire Format

```
┌──────────────┬──────────┬───────────────────────────────────────┐
│ Length (4B)   │ Type (1B)│ Encrypted Payload                     │
│ big-endian    │          │ [Nonce 12B] [Ciphertext] [GCM Tag 16B]│
└──────────────┴──────────┴───────────────────────────────────────┘
```

---

## 📁 Project Structure

```
Secured-remote-desktop-controller/
│
├── server.py            # 🖥️  Server — runs on the controlled machine
├── client.py            # 🎮  Client — runs on the controlling machine
│
├── crypto_utils.py      # 🔐  AES-256-GCM, X25519 ECDH, HKDF, HMAC
├── protocol.py          # 📡  Message framing, JSON serialization
├── auth_manager.py      # 🔑  bcrypt auth, rate limiting, sessions
├── config.py            # ⚙️   YAML + env var configuration loader
├── logger.py            # 📝  Structured logging (console + file + audit)
│
├── generate_certs.py    # 📜  TLS certificate generator (CA + server)
├── hash_password.py     # #️⃣   bcrypt password hashing utility
│
├── config.yaml          # ⚙️   Default configuration (no secrets!)
├── .env.example         # 🔒  Environment variable template
├── requirements.txt     # 📦  Python dependencies
├── .gitignore           # 🚫  Security-aware gitignore
└── README.md            # 📖  This documentation
```

### Module Responsibilities

| Module | Security Role |
|---|---|
| `crypto_utils.py` | Core cryptographic operations — ECDH key agreement, HKDF key derivation, AES-256-GCM encrypt/decrypt, HMAC signing |
| `protocol.py` | Secure message protocol — length-prefixed framing, strict type validation, JSON-only serialization (no pickle) |
| `auth_manager.py` | Authentication engine — bcrypt verification, per-IP rate limiting + lockout, session token lifecycle |
| `config.py` | Secret management — loads secrets from environment only, never from config files |
| `logger.py` | Security monitoring — separate audit log for auth events, connection tracking, anomaly detection |
| `generate_certs.py` | PKI management — self-signed CA and server certificates with SAN support |

---

## 📋 Prerequisites

- **Python 3.10+**
- Both machines on the **same network** (or with network connectivity)
- **OpenSSL** (usually pre-installed with Python)

---

## 🚀 Installation

### 1. Clone the Repository

```bash
git clone https://github.com/yourusername/Secured-remote-desktop-controller.git
cd Secured-remote-desktop-controller
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Generate TLS Certificates

```bash
# Replace with your server's IP address
python generate_certs.py 192.168.1.100
```

This creates:
- `certs/ca.crt` — **Copy this to the client machine**
- `certs/server.crt` + `certs/server.key` — Stay on server

### 4. Set Up Password

**Option A: Environment variable (development)**
```bash
set RDC_PASSWORD=YourStrongPassword123!
```

**Option B: bcrypt hash (production)**
```bash
python hash_password.py
# Copy the output hash
set RDC_PASSWORD_HASH=$2b$12$...your_hash...
```

### 5. Configure Environment

```bash
# Copy .env template
copy .env.example .env
# Edit .env with your values
```

---

## 📖 Usage

### Start the Server (on machine to be controlled)

```bash
set RDC_PASSWORD=YourSecurePassword
python server.py
```

Output:
```
==========================================================
   🔒  Secured Remote Desktop Controller — Server
==========================================================

   🌐 Listening:     0.0.0.0:5555
   🔐 TLS:           Enabled (TLS 1.2+)
   🔑 Key Exchange:  X25519 ECDH (forward secrecy)
   🛡️  Encryption:    AES-256-GCM (authenticated)
   🔒 Auth:          bcrypt (12 rounds)
   ⏱️  Rate Limit:    5 attempts / 300s lockout
   ⏳ Session TTL:   3600s

   Waiting for connections...
```

### Start the Client (on controlling machine)

```bash
set SERVER_IP=192.168.1.100
set RDC_PASSWORD=YourSecurePassword
python client.py
```

Output:
```
   🌐 Connecting to 192.168.1.100:5555...
   ✅ TLS connection established
   🔑 Performing ECDH key exchange...
   ✅ Session keys derived (AES-256-GCM)
   🔐 Authenticating...
   ✅ Authenticated (mode: full)

   🖥️  Remote desktop session active!
```

### Controls

| Action | Input |
|---|---|
| Move remote cursor | Move your mouse |
| Left click | Left click |
| Type on remote | Type normally |
| Exit fullscreen | Press `Esc` |
| End session | Close the window |

---

## ⚙️ Configuration

### config.yaml

```yaml
network:
  host: "0.0.0.0"          # Server bind address
  port: 5555                # Server port
  server_ip: "127.0.0.1"   # For client connection

security:
  tls_cert: "certs/server.crt"
  tls_key:  "certs/server.key"
  tls_ca:   "certs/ca.crt"

auth:
  max_attempts: 5           # Failed logins before lockout
  lockout_duration: 300     # Lockout period (seconds)
  session_timeout: 3600     # Session TTL (seconds)
  allowed_ips: []           # IP whitelist (empty = allow all)

streaming:
  fps: 30
  compression_level: 1      # zlib level (1-9)
  quality: 80               # JPEG quality (1-100)
```

### Environment Variables

| Variable | Purpose | Required |
|---|---|---|
| `RDC_PASSWORD` | Authentication password (plaintext) | Yes* |
| `RDC_PASSWORD_HASH` | bcrypt hash (use instead of plaintext) | Yes* |
| `SERVER_IP` | Server IP for client connection | Client only |

*One of `RDC_PASSWORD` or `RDC_PASSWORD_HASH` is required.

---

## 🔍 Security Mechanisms Deep Dive

### 1. TLS 1.2+ Transport Encryption
- Self-signed PKI with RSA-4096 CA and RSA-2048 server certificate
- Strong cipher suites: `ECDHE+AESGCM`, `ECDHE+CHACHA20`
- Client verifies server identity via CA certificate
- Prevents passive eavesdropping and MITM attacks

### 2. X25519 ECDH Key Exchange
- Ephemeral key pairs generated per session
- **Forward secrecy**: Compromising long-term keys doesn't decrypt past sessions
- 128-bit security level (equivalent to RSA-3072)
- Used in TLS 1.3, Signal Protocol, WireGuard

### 3. AES-256-GCM Authenticated Encryption
- 256-bit key derived via HKDF-SHA256 from ECDH shared secret
- Random 96-bit nonce per message (prevents replay)
- 128-bit GCM authentication tag (detects tampering)
- Provides both confidentiality AND integrity (AEAD cipher)

### 4. bcrypt Password Hashing
- 12-round Blowfish-based key derivation
- Built-in random salt (prevents rainbow table attacks)
- Intentionally slow (~250ms per hash — makes brute-force impractical)
- Constant-time comparison (prevents timing attacks)

### 5. Rate Limiting & Account Lockout
- Per-IP tracking of failed authentication attempts
- Configurable threshold (default: 5 attempts)
- Automatic lockout with configurable duration (default: 5 minutes)
- Prevents online brute-force attacks (CWE-307)

### 6. Session Management
- 256-bit cryptographically random session tokens (via `secrets.token_hex`)
- Configurable inactivity timeout (default: 1 hour)
- Explicit session revocation on disconnect
- Heartbeat keep-alive mechanism (30-second interval)

### 7. JSON Serialization (No Pickle)
- **Eliminates Remote Code Execution** via insecure deserialization (CWE-502)
- Original code used `pickle.loads()` on untrusted network data — a critical vulnerability
- JSON is safe: it can only represent data, not executable code
- Strict schema validation on all deserialized events

### 8. Input Validation Whitelist
- Only whitelisted key names are accepted (prevents command injection)
- Mouse coordinates are bounds-checked against screen dimensions
- Event types validated against `VALID_EVENT_TYPES` set
- Invalid inputs are logged and rejected

### 9. Audit Logging
- **Console**: Real-time operational monitoring (INFO level)
- **Debug file**: Detailed logs with source locations (DEBUG level)
- **Audit file**: Security events only — auth attempts, rate limits, session lifecycle
- Supports incident response and forensic analysis

---

## 🎯 Threat Model & Mitigations

| Threat | MITRE / CWE | Mitigation |
|---|---|---|
| **Eavesdropping** | — | TLS 1.2+ transport + AES-256-GCM application encryption |
| **Man-in-the-Middle** | — | TLS certificate verification against CA |
| **Replay Attacks** | — | Random nonce per AES-GCM message |
| **Brute Force** | CWE-307 | Rate limiting + bcrypt (slow hashing) |
| **Credential Theft** | CWE-798 | Environment variables, not hardcoded |
| **Deserialization RCE** | CWE-502 | JSON instead of pickle |
| **Command Injection** | CWE-78 | Input whitelist validation |
| **Session Hijacking** | CWE-384 | 256-bit random tokens + timeout |
| **Data Tampering** | CWE-345 | GCM authentication tag on every message |
| **Forward Secrecy Breach** | — | Ephemeral X25519 ECDH per session |
| **Rainbow Table** | CWE-916 | bcrypt with random salt |
| **Timing Attack** | CWE-208 | Constant-time password comparison |

---

## 🛠️ Technologies Used

| Technology | Purpose | Security Relevance |
|---|---|---|
| `cryptography` | AES-GCM, X25519, HKDF, RSA, X.509 | Industry-standard crypto library |
| `bcrypt` | Password hashing | GPU-resistant KDF |
| `ssl` (stdlib) | TLS transport | Channel encryption |
| Python `secrets` | Session token generation | CSPRNG (cryptographically secure) |
| `cv2` (OpenCV) | JPEG encode/decode | Replaces pickle for frames |
| `pyautogui` | Screen capture + input sim | Server-side functionality |
| `pynput` | Input event capture | Client-side functionality |
| `tkinter` | GUI display | Client interface |
| `PyYAML` | Configuration | Settings management |
| `python-dotenv` | Secret loading | Environment-based secrets |

---

## ⚠️ Disclaimer

> **This tool is developed for educational purposes and authorized use only.**
>
> Unauthorized access to computer systems is illegal under the Computer Fraud and Abuse Act (CFAA) and similar laws worldwide.
>
> This project demonstrates:
> - Applied cryptography (AES-GCM, ECDH, HKDF, bcrypt)
> - Network security (TLS, certificate management)
> - Secure software design (defense in depth, input validation)
> - Security engineering practices (audit logging, rate limiting, session management)
>
> **Always obtain explicit written permission before using this tool on any machine.**
> The developer assumes no liability for misuse.

---

## 📜 License

This project is open source and available under the [MIT License](LICENSE).

---

<p align="center">
  <b>Built with 🐍 Python • 9-Layer Security Stack • A Cybersecurity Portfolio Project</b>
</p>