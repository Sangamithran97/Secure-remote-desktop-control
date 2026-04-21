"""
Secured Remote Desktop Controller — Server
===========================================

Runs on the machine to be remotely controlled.

Security Stack:
  Layer 1: TLS 1.2+ transport encryption (server certificate authentication)
  Layer 2: X25519 ECDH key exchange (per-session forward secrecy)
  Layer 3: AES-256-GCM application-level encryption (authenticated encryption)
  Layer 4: bcrypt password verification (brute-force resistant)
  Layer 5: Rate limiting + IP whitelisting (access control)
  Layer 6: Session tokens + timeout (session management)
  Layer 7: JSON serialization (prevents deserialization RCE)
  Layer 8: Input validation whitelist (prevents injection)
  Layer 9: Structured audit logging (incident response)

Usage:
    1. Generate certificates:  python generate_certs.py <server_ip>
    2. Set password:           set RDC_PASSWORD=your_secure_password
    3. Start server:           python server.py
"""

import ssl
import socket
import threading
import time
import json
import sys

import cv2
import numpy as np
import pyautogui

from crypto_utils import DHKeyExchange, SessionCipher
from protocol import (
    MessageType,
    send_message,
    recv_message,
    encode_frame,
    decode_control,
    VALID_EVENT_TYPES,
)
from auth_manager import AuthManager
from config import Config
from logger import setup_logger


# ================================================================
#  Initialization
# ================================================================

config = Config()
log = setup_logger("server")


# ================================================================
#  TLS Configuration
# ================================================================


def create_tls_context() -> ssl.SSLContext:
    """
    Create a hardened TLS server context.

    Security settings:
    - Minimum TLS 1.2 (disables TLS 1.0, 1.1, SSLv2, SSLv3)
    - Strong cipher suites only (ECDHE + AESGCM / CHACHA20)
    - Server certificate loaded from config paths
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        certfile=config.tls_cert,
        keyfile=config.tls_key,
    )

    # Enforce TLS 1.2 minimum
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    # Strong cipher suites only
    context.set_ciphers(
        "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20"
    )

    log.info("TLS context created — TLS 1.2+, strong ciphers only")
    return context


# ================================================================
#  Key Exchange
# ================================================================


def perform_key_exchange(conn) -> SessionCipher:
    """
    Perform X25519 ECDH key exchange with the client.

    Returns a SessionCipher initialized with the derived shared secret.
    Both sides generate ephemeral key pairs — providing forward secrecy.
    """
    dh = DHKeyExchange()

    # Send server's ephemeral public key
    send_message(conn, MessageType.DH_PUBLIC_KEY, dh.public_key_bytes)
    log.debug("Sent server ECDH public key (32 bytes)")

    # Receive client's ephemeral public key
    msg_type, client_pub_key = recv_message(conn)
    if msg_type != MessageType.DH_PUBLIC_KEY:
        raise ValueError(f"Expected DH_PUBLIC_KEY, got {msg_type}")

    log.debug("Received client ECDH public key (32 bytes)")

    # Derive shared secret → HKDF → AES + HMAC keys
    shared_secret = dh.derive_shared_secret(client_pub_key)
    cipher = SessionCipher(shared_secret)

    log.info(
        "Key exchange complete — session keys derived via "
        "X25519 ECDH + HKDF-SHA256"
    )
    return cipher


# ================================================================
#  Authentication
# ================================================================


def authenticate_client(
    conn, cipher: SessionCipher, auth_mgr: AuthManager, client_ip: str
) -> str | None:
    """
    Authenticate the client using password verification.

    Flow:
    1. Check rate limit for client IP
    2. Receive encrypted password from client
    3. Verify against bcrypt hash
    4. On success: create session token
    5. On failure: record attempt for rate limiting

    Returns:
        Session token string on success, None on failure.
    """
    # Check rate limiting
    allowed, wait_time = auth_mgr.check_rate_limit(client_ip)
    if not allowed:
        log.warning(
            f"SECURITY: Rate limit exceeded for {client_ip} — "
            f"locked out for {wait_time:.0f}s"
        )
        result = json.dumps(
            {"status": "RATE_LIMITED", "wait": int(wait_time)}
        ).encode()
        send_message(
            conn, MessageType.AUTH_RESULT, cipher.encrypt(result)
        )
        return None

    # Receive encrypted auth request
    msg_type, encrypted_data = recv_message(conn)
    if msg_type != MessageType.AUTH_REQUEST:
        raise ValueError(f"Expected AUTH_REQUEST, got {msg_type}")

    auth_data = json.loads(cipher.decrypt(encrypted_data).decode())
    password = auth_data.get("password", "")
    requested_mode = auth_data.get("mode", "full")

    # Verify password against bcrypt hash
    if auth_mgr.verify_password(password):
        auth_mgr.clear_failed_attempts(client_ip)
        session_token = auth_mgr.create_session(
            client_ip, permissions=requested_mode
        )

        result = json.dumps(
            {
                "status": "AUTH_SUCCESS",
                "session_token": session_token,
                "permissions": requested_mode,
            }
        ).encode()
        send_message(
            conn, MessageType.AUTH_RESULT, cipher.encrypt(result)
        )

        log.info(
            f"SECURITY: Auth SUCCESS — {client_ip} "
            f"(mode: {requested_mode})"
        )
        return session_token
    else:
        remaining = auth_mgr.record_failed_attempt(client_ip)
        result = json.dumps(
            {
                "status": "AUTH_FAILED",
                "attempts_remaining": remaining,
            }
        ).encode()
        send_message(
            conn, MessageType.AUTH_RESULT, cipher.encrypt(result)
        )

        log.warning(
            f"SECURITY: Auth FAILED — {client_ip} "
            f"({remaining} attempts remaining)"
        )
        return None


# ================================================================
#  Screen Streaming
# ================================================================


def stream_screen(
    conn,
    cipher: SessionCipher,
    send_lock: threading.Lock,
    session_token: str,
    auth_mgr: AuthManager,
) -> None:
    """
    Capture and stream AES-256-GCM encrypted screen frames.

    Pipeline: Screenshot → JPEG encode → zlib compress → AES-GCM encrypt → send

    This replaces the original pickle-based pipeline, eliminating
    deserialization vulnerabilities (CWE-502).
    """
    frame_count = 0
    frame_interval = 1.0 / config.fps

    log.info(
        f"Streaming started — {config.fps} FPS target, "
        f"JPEG quality {config.quality}"
    )

    try:
        while True:
            start_time = time.time()

            # Validate session is still active
            valid, _ = auth_mgr.validate_session(session_token)
            if not valid:
                log.warning("Session expired during streaming")
                break

            # Capture screen
            screenshot = pyautogui.screenshot()
            frame = np.array(screenshot)
            frame = cv2.cvtColor(frame, cv2.COLOR_RGB2BGR)

            # Encode as JPEG (replaces pickle serialization)
            _, buffer = cv2.imencode(
                ".jpg",
                frame,
                [cv2.IMWRITE_JPEG_QUALITY, config.quality],
            )
            frame_bytes = buffer.tobytes()

            # Compress + encrypt
            compressed = encode_frame(
                frame_bytes, config.compression_level
            )
            encrypted = cipher.encrypt(compressed)

            # Thread-safe send
            with send_lock:
                send_message(conn, MessageType.FRAME_DATA, encrypted)

            frame_count += 1
            if frame_count % 300 == 0:  # Log every ~10 seconds
                log.debug(f"Streamed {frame_count} frames")

            # Frame rate control
            elapsed = time.time() - start_time
            sleep_time = frame_interval - elapsed
            if sleep_time > 0:
                time.sleep(sleep_time)

    except (ConnectionError, BrokenPipeError, OSError):
        log.info("Client disconnected during streaming")
    except Exception as e:
        log.error(f"Streaming error: {e}")


# ================================================================
#  Input Control
# ================================================================

# Whitelisted key names for pyautogui.press()
VALID_KEYS = set("abcdefghijklmnopqrstuvwxyz0123456789") | {
    "enter",
    "tab",
    "space",
    "backspace",
    "delete",
    "escape",
    "up",
    "down",
    "left",
    "right",
    "home",
    "end",
    "pageup",
    "pagedown",
    "shift",
    "shiftleft",
    "shiftright",
    "ctrl",
    "ctrlleft",
    "ctrlright",
    "alt",
    "altleft",
    "altright",
    "capslock",
    "f1",
    "f2",
    "f3",
    "f4",
    "f5",
    "f6",
    "f7",
    "f8",
    "f9",
    "f10",
    "f11",
    "f12",
}

VALID_CLICK_ACTIONS = {"down", "up"}


def execute_control(event: dict) -> None:
    """
    Execute a validated control event via pyautogui.

    All events are validated against whitelists to prevent
    command injection (CWE-78).
    """
    event_type = event.get("type")

    if event_type not in VALID_EVENT_TYPES:
        log.warning(f"Blocked invalid event type: {event_type}")
        return

    if event_type == "MOUSE_MOVE":
        try:
            x = int(event.get("x", 0))
            y = int(event.get("y", 0))
        except (ValueError, TypeError):
            log.warning("Invalid mouse coordinates")
            return

        # Bounds checking
        screen_w, screen_h = pyautogui.size()
        x = max(0, min(x, screen_w - 1))
        y = max(0, min(y, screen_h - 1))
        pyautogui.moveTo(x, y)

    elif event_type == "MOUSE_CLICK":
        action = event.get("action")
        if action in VALID_CLICK_ACTIONS:
            if action == "down":
                pyautogui.mouseDown()
            else:
                pyautogui.mouseUp()
        else:
            log.warning(f"Blocked invalid click action: {action}")

    elif event_type == "KEY_PRESS":
        key = str(event.get("key", "")).lower().strip()
        # Remove 'Key.' prefix from pynput keys
        if key.startswith("key."):
            key = key[4:]
        if key in VALID_KEYS:
            pyautogui.press(key)
        else:
            log.debug(f"Blocked invalid key: {key}")


def receive_controls(
    conn,
    cipher: SessionCipher,
    send_lock: threading.Lock,
    session_token: str,
    auth_mgr: AuthManager,
) -> None:
    """
    Receive and execute encrypted control inputs from the client.

    Handles: CONTROL_INPUT, HEARTBEAT, SESSION_END messages.
    Enforces role-based access control (view_only vs. full).
    """
    try:
        while True:
            msg_type, encrypted_data = recv_message(conn)

            # ---- Heartbeat (session keep-alive) ----
            if msg_type == MessageType.HEARTBEAT:
                auth_mgr.validate_session(session_token)
                with send_lock:
                    send_message(
                        conn,
                        MessageType.HEARTBEAT,
                        cipher.encrypt(b"pong"),
                    )
                continue

            # ---- Session End ----
            if msg_type == MessageType.SESSION_END:
                log.info("Client requested session termination")
                auth_mgr.revoke_session(session_token)
                break

            # ---- Control Input ----
            if msg_type != MessageType.CONTROL_INPUT:
                log.warning(f"Unexpected message type: {msg_type}")
                continue

            # Validate session + check permissions
            valid, session_info = auth_mgr.validate_session(session_token)
            if not valid:
                log.warning(
                    "Session expired — rejecting control input"
                )
                break

            if session_info["permissions"] == "view_only":
                # Silently ignore control inputs for view-only sessions
                continue

            # Decrypt and execute
            decrypted = cipher.decrypt(encrypted_data)
            event = decode_control(decrypted)
            execute_control(event)

    except (ConnectionError, BrokenPipeError, OSError):
        log.info("Client disconnected")
    except Exception as e:
        log.error(f"Control handler error: {e}")


# ================================================================
#  IP Whitelisting
# ================================================================


def check_ip_whitelist(client_ip: str) -> bool:
    """
    Check if the client IP is in the allowed list.

    If the whitelist is empty, all IPs are allowed.
    """
    if not config.allowed_ips:
        return True
    return client_ip in config.allowed_ips


# ================================================================
#  Client Connection Handler
# ================================================================


def handle_client(
    conn, addr, auth_mgr: AuthManager
) -> None:
    """
    Handle a single client connection through the full security stack.

    Phases:
    1. IP whitelist check
    2. X25519 ECDH key exchange
    3. Password authentication
    4. Screen streaming + input control (concurrent threads)
    """
    client_ip = addr[0]
    session_token = None

    log.info(f"New connection from {client_ip}:{addr[1]}")

    # ---- Phase 0: IP Whitelist ----
    if not check_ip_whitelist(client_ip):
        log.warning(
            f"SECURITY: Rejected connection — "
            f"IP {client_ip} not in whitelist"
        )
        conn.close()
        return

    try:
        # ---- Phase 1: ECDH Key Exchange ----
        log.info(f"[{client_ip}] Starting ECDH key exchange...")
        cipher = perform_key_exchange(conn)

        # ---- Phase 2: Authentication ----
        log.info(f"[{client_ip}] Authenticating...")
        session_token = authenticate_client(
            conn, cipher, auth_mgr, client_ip
        )

        if not session_token:
            log.warning(
                f"[{client_ip}] Authentication failed — "
                f"closing connection"
            )
            conn.close()
            return

        # ---- Phase 3: Start Session ----
        log.info(
            f"[{client_ip}] Session established — "
            f"starting streaming and control"
        )

        # Send lock for thread-safe socket writes
        send_lock = threading.Lock()

        stream_thread = threading.Thread(
            target=stream_screen,
            args=(conn, cipher, send_lock, session_token, auth_mgr),
            daemon=True,
        )
        control_thread = threading.Thread(
            target=receive_controls,
            args=(conn, cipher, send_lock, session_token, auth_mgr),
            daemon=True,
        )

        stream_thread.start()
        control_thread.start()

        # Wait for both threads to finish
        stream_thread.join()
        control_thread.join()

    except Exception as e:
        log.error(f"[{client_ip}] Connection error: {e}")
    finally:
        if session_token:
            auth_mgr.revoke_session(session_token)
        conn.close()
        log.info(f"[{client_ip}] Connection closed")


# ================================================================
#  Main Entry Point
# ================================================================


def main():
    """Start the Secured Remote Desktop Controller server."""

    print()
    print("=" * 58)
    print("   🔒  Secured Remote Desktop Controller — Server")
    print("=" * 58)
    print()

    # ---- Initialize Password Hash ----
    if config.password_hash:
        password_hash = config.password_hash.encode()
        log.info("Using pre-computed bcrypt hash from environment")
    elif config.password:
        password_hash = AuthManager.hash_password(config.password)
        log.info("Password hashed with bcrypt (12 rounds)")
    else:
        log.error(
            "No password configured! "
            "Set RDC_PASSWORD or RDC_PASSWORD_HASH environment variable."
        )
        print("❌ Set RDC_PASSWORD or RDC_PASSWORD_HASH and try again.")
        sys.exit(1)

    # ---- Initialize Auth Manager ----
    auth_mgr = AuthManager(
        password_hash=password_hash,
        max_attempts=config.max_auth_attempts,
        lockout_duration=config.lockout_duration,
        session_timeout=config.session_timeout,
    )

    # ---- Initialize TLS Context ----
    tls_context = create_tls_context()

    # ---- Create Server Socket ----
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(
        socket.SOL_SOCKET, socket.SO_REUSEADDR, 1
    )
    server_socket.bind((config.host, config.port))
    server_socket.listen(5)

    # ---- Wrap with TLS ----
    tls_server = tls_context.wrap_socket(
        server_socket, server_side=True
    )

    # ---- Print Security Summary ----
    log.info(f"Server listening on {config.host}:{config.port}")
    print(f"   🌐 Listening:     {config.host}:{config.port}")
    print(f"   🔐 TLS:           Enabled (TLS 1.2+)")
    print(f"   🔑 Key Exchange:  X25519 ECDH (forward secrecy)")
    print(f"   🛡️  Encryption:    AES-256-GCM (authenticated)")
    print(f"   🔒 Auth:          bcrypt (12 rounds)")
    print(
        f"   ⏱️  Rate Limit:    {config.max_auth_attempts} attempts / "
        f"{config.lockout_duration}s lockout"
    )
    print(
        f"   ⏳ Session TTL:   {config.session_timeout}s"
    )
    if config.allowed_ips:
        print(f"   📋 IP Whitelist:  {config.allowed_ips}")
    else:
        print(f"   📋 IP Whitelist:  Disabled (all IPs allowed)")
    print()
    print("   Waiting for connections...")
    print()

    # ---- Accept Connections ----
    try:
        while True:
            conn, addr = tls_server.accept()
            client_thread = threading.Thread(
                target=handle_client,
                args=(conn, addr, auth_mgr),
                daemon=True,
            )
            client_thread.start()
    except KeyboardInterrupt:
        log.info("Server shutting down (Ctrl+C)")
        print("\n🛑 Server stopped.")
    finally:
        tls_server.close()


if __name__ == "__main__":
    main()
