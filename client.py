"""
Secured Remote Desktop Controller — Client
===========================================

Connects to the RDC server, displays the remote screen,
and forwards mouse/keyboard input with end-to-end encryption.

Security Stack:
  Layer 1: TLS 1.2+ with CA certificate verification
  Layer 2: X25519 ECDH key exchange (per-session forward secrecy)
  Layer 3: AES-256-GCM encryption on all application data
  Layer 4: Password transmitted over encrypted channel only
  Layer 5: Session token management with heartbeat keep-alive
  Layer 6: JSON serialization (no pickle — prevents RCE)

Usage:
    1. Copy ca.crt from the server machine to this machine
    2. Set environment:  set SERVER_IP=<server_ip>
                         set RDC_PASSWORD=<password>
    3. Run:             python client.py
"""

import ssl
import socket
import threading
import time
import json
import sys

import cv2
import numpy as np
import tkinter as tk
from PIL import Image, ImageTk
from pynput.mouse import Listener as MouseListener
from pynput.keyboard import Listener as KeyboardListener

from crypto_utils import DHKeyExchange, SessionCipher
from protocol import (
    MessageType,
    send_message,
    recv_message,
    decode_frame,
    encode_control,
)
from config import Config
from logger import setup_logger


# ================================================================
#  Initialization
# ================================================================

config = Config()
log = setup_logger("client")


# ================================================================
#  Secure Client Class
# ================================================================


class SecureRemoteClient:
    """
    Encrypted remote desktop client with full security stack.

    Handles TLS connection, ECDH key exchange, authentication,
    encrypted frame reception, and encrypted input forwarding.
    """

    def __init__(self):
        self.conn = None
        self.cipher: SessionCipher | None = None
        self.session_token: str | None = None
        self.permissions: str = "full"
        self.running = False
        self._send_lock = threading.Lock()

    # ---- Connection ----

    def connect(self) -> None:
        """
        Establish a TLS-encrypted connection to the server.

        The client verifies the server's certificate against the
        CA certificate (ca.crt) — preventing MITM attacks.
        """
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(config.tls_ca)
        context.minimum_version = ssl.TLSVersion.TLSv1_2

        # For self-signed certs: verify CA but skip hostname check
        context.check_hostname = False

        raw_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.conn = context.wrap_socket(
            raw_socket, server_hostname=config.server_ip
        )
        self.conn.connect((config.server_ip, config.port))

        tls_version = self.conn.version()
        cipher_name = self.conn.cipher()[0]
        log.info(
            f"Connected via {tls_version} "
            f"(cipher: {cipher_name})"
        )

    # ---- Key Exchange ----

    def key_exchange(self) -> None:
        """
        Perform X25519 ECDH key exchange with the server.

        Establishes a shared secret used to derive AES-256 and HMAC
        keys via HKDF. Each session uses fresh ephemeral keys for
        forward secrecy.
        """
        # Receive server's ephemeral public key
        msg_type, server_pub_key = recv_message(self.conn)
        if msg_type != MessageType.DH_PUBLIC_KEY:
            raise ValueError(f"Expected DH_PUBLIC_KEY, got {msg_type}")

        # Generate client's ephemeral key pair and send public key
        dh = DHKeyExchange()
        send_message(
            self.conn, MessageType.DH_PUBLIC_KEY, dh.public_key_bytes
        )

        # Derive shared secret → session keys
        shared_secret = dh.derive_shared_secret(server_pub_key)
        self.cipher = SessionCipher(shared_secret)

        log.info(
            "Key exchange complete — "
            "AES-256-GCM + HMAC-SHA256 session keys derived"
        )

    # ---- Authentication ----

    def authenticate(
        self, password: str, mode: str = "full"
    ) -> bool:
        """
        Authenticate with the server using encrypted password.

        The password is encrypted with AES-256-GCM before being sent
        over the already-TLS-encrypted channel (defense in depth).

        Args:
            password: User's password.
            mode: "full" (view + control) or "view_only".

        Returns:
            True on success, False on failure.
        """
        auth_data = json.dumps(
            {"password": password, "mode": mode}
        ).encode()

        send_message(
            self.conn,
            MessageType.AUTH_REQUEST,
            self.cipher.encrypt(auth_data),
        )

        msg_type, encrypted_result = recv_message(self.conn)
        if msg_type != MessageType.AUTH_RESULT:
            raise ValueError(f"Expected AUTH_RESULT, got {msg_type}")

        result = json.loads(
            self.cipher.decrypt(encrypted_result).decode()
        )

        status = result["status"]

        if status == "AUTH_SUCCESS":
            self.session_token = result["session_token"]
            self.permissions = result["permissions"]
            log.info(
                f"Authentication successful "
                f"(permissions: {self.permissions})"
            )
            return True
        elif status == "RATE_LIMITED":
            wait = result.get("wait", "?")
            log.warning(
                f"Rate limited — try again in {wait} seconds"
            )
            return False
        else:
            remaining = result.get("attempts_remaining", "?")
            log.warning(
                f"Authentication failed — "
                f"{remaining} attempts remaining"
            )
            return False

    # ---- Thread-Safe Sending ----

    def send_encrypted(
        self, msg_type: MessageType, data: bytes
    ) -> None:
        """Send an encrypted message with thread-safe socket access."""
        with self._send_lock:
            send_message(
                self.conn, msg_type, self.cipher.encrypt(data)
            )

    # ---- Cleanup ----

    def close(self) -> None:
        """Cleanly terminate the session and close the connection."""
        self.running = False
        try:
            with self._send_lock:
                send_message(
                    self.conn,
                    MessageType.SESSION_END,
                    self.cipher.encrypt(b"bye"),
                )
        except Exception:
            pass
        finally:
            if self.conn:
                self.conn.close()
            log.info("Connection closed")


# ================================================================
#  Main Entry Point
# ================================================================


def main():
    """Start the Secured Remote Desktop Controller client."""

    print()
    print("=" * 58)
    print("   🔒  Secured Remote Desktop Controller — Client")
    print("=" * 58)
    print()

    # ---- Get Password ----
    password = config.password
    if not password:
        try:
            import getpass

            password = getpass.getpass("Enter password: ")
        except Exception:
            password = input("Enter password: ")

    if not password:
        print("❌ No password provided. Exiting.")
        sys.exit(1)

    # ---- Initialize Client ----
    client = SecureRemoteClient()

    try:
        # Phase 1: TLS Connection
        print(f"   🌐 Connecting to {config.server_ip}:{config.port}...")
        client.connect()
        print(f"   ✅ TLS connection established")

        # Phase 2: Key Exchange
        print(f"   🔑 Performing ECDH key exchange...")
        client.key_exchange()
        print(f"   ✅ Session keys derived (AES-256-GCM)")

        # Phase 3: Authentication
        print(f"   🔐 Authenticating...")
        if not client.authenticate(password):
            print("   ❌ Authentication failed. Exiting.")
            sys.exit(1)
        print(f"   ✅ Authenticated (mode: {client.permissions})")

        print()
        print("   🖥️  Remote desktop session active!")
        print("   Press Esc to exit fullscreen, close window to end.")
        print()

        client.running = True

        # ---- Setup GUI ----
        root = tk.Tk()
        root.title("🔒 Secured Remote Desktop [Encrypted]")

        screen_width = root.winfo_screenwidth()
        screen_height = root.winfo_screenheight()
        root.geometry(f"{screen_width}x{screen_height}")
        root.attributes("-fullscreen", True)

        label = tk.Label(root, bg="black")
        label.pack(fill=tk.BOTH, expand=True)

        # ---- Frame Receiver ----
        def receive_messages():
            """Receive and display encrypted frames from the server."""
            if not client.running:
                return

            try:
                msg_type, encrypted_data = recv_message(client.conn)

                if msg_type == MessageType.FRAME_DATA:
                    # Decrypt → decompress → decode JPEG
                    compressed = client.cipher.decrypt(encrypted_data)
                    frame_bytes = decode_frame(compressed)

                    nparr = np.frombuffer(frame_bytes, np.uint8)
                    frame = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
                    frame = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)

                    img = Image.fromarray(frame)
                    img = img.resize((screen_width, screen_height))
                    img_tk = ImageTk.PhotoImage(img)

                    label.config(image=img_tk)
                    label.image = img_tk

                elif msg_type == MessageType.HEARTBEAT:
                    # Heartbeat response — just acknowledge
                    pass

                # Schedule next receive
                root.after(1, receive_messages)

            except Exception as e:
                log.error(f"Connection error: {e}")
                client.running = False
                root.quit()

        receive_messages()

        # ---- Input Forwarding ----
        def send_control(event_data: dict) -> None:
            """Send an encrypted control event to the server."""
            if not client.running:
                return
            if client.permissions == "view_only":
                return
            try:
                client.send_encrypted(
                    MessageType.CONTROL_INPUT,
                    encode_control(event_data),
                )
            except Exception:
                pass

        def on_move(x, y):
            send_control({"type": "MOUSE_MOVE", "x": x, "y": y})

        def on_click(x, y, button, pressed):
            if button.name == "left":
                send_control(
                    {
                        "type": "MOUSE_CLICK",
                        "action": "down" if pressed else "up",
                    }
                )

        def on_press(key):
            try:
                key_value = (
                    key.char
                    if hasattr(key, "char") and key.char
                    else str(key)
                )
                send_control(
                    {"type": "KEY_PRESS", "key": key_value}
                )
            except AttributeError:
                pass

        # Start input listeners
        mouse_listener = MouseListener(
            on_move=on_move, on_click=on_click
        )
        keyboard_listener = KeyboardListener(on_press=on_press)

        threading.Thread(
            target=mouse_listener.start, daemon=True
        ).start()
        threading.Thread(
            target=keyboard_listener.start, daemon=True
        ).start()

        # ---- Heartbeat Thread ----
        def heartbeat_loop():
            """Send periodic heartbeats to keep the session alive."""
            while client.running:
                try:
                    client.send_encrypted(
                        MessageType.HEARTBEAT, b"ping"
                    )
                    time.sleep(30)
                except Exception:
                    break

        threading.Thread(
            target=heartbeat_loop, daemon=True
        ).start()

        # ---- Window Controls ----
        root.bind(
            "<Escape>",
            lambda e: root.attributes("-fullscreen", False),
        )

        def on_close():
            client.close()
            root.destroy()

        root.protocol("WM_DELETE_WINDOW", on_close)

        root.mainloop()

        mouse_listener.stop()
        keyboard_listener.stop()

    except ConnectionRefusedError:
        print(
            f"❌ Could not connect to {config.server_ip}:{config.port}"
        )
        print("   Is the server running?")
        sys.exit(1)
    except FileNotFoundError as e:
        print(f"❌ Certificate file not found: {e}")
        print(
            "   Run generate_certs.py first and copy ca.crt "
            "to the client machine."
        )
        sys.exit(1)
    except Exception as e:
        log.error(f"Client error: {e}")
        print(f"❌ Error: {e}")
    finally:
        client.close()


if __name__ == "__main__":
    main()
