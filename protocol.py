"""
Network Protocol for Secured Remote Desktop Controller
=======================================================

Defines the message framing protocol, message types, and serialization.

Protocol Format:
    [4 bytes: message length (big-endian uint32)]
    [1 byte:  message type]
    [N bytes: payload]

Key security decisions:
- JSON serialization for control messages (replaces pickle to prevent RCE)
- zlib compression for frame data (reduces bandwidth)
- Length-prefixed framing (prevents message boundary attacks)
- Strict message type validation
"""

import struct
import json
import zlib
from enum import IntEnum


class MessageType(IntEnum):
    """
    Protocol message types.

    The handshake proceeds in order:
        DH_PUBLIC_KEY → AUTH_REQUEST → AUTH_RESULT

    After authentication:
        FRAME_DATA, CONTROL_INPUT, HEARTBEAT, SESSION_END
    """

    # Key exchange phase
    DH_PUBLIC_KEY = 0x01

    # Authentication phase
    AUTH_REQUEST = 0x02
    AUTH_RESULT = 0x03

    # Session phase
    FRAME_DATA = 0x10
    CONTROL_INPUT = 0x11
    HEARTBEAT = 0x12
    SESSION_END = 0x13


# Maximum message size: 50 MB (prevents memory exhaustion attacks)
MAX_MESSAGE_SIZE = 50 * 1024 * 1024

# Header size: 4 bytes length + 1 byte type
HEADER_LENGTH_SIZE = 4


def send_message(sock, msg_type: MessageType, payload: bytes) -> None:
    """
    Send a length-prefixed, typed message over a socket.

    Wire format: [4 bytes: total_body_len] [1 byte: type] [N bytes: payload]

    Args:
        sock: Connected socket.
        msg_type: MessageType enum value.
        payload: Raw payload bytes (may be encrypted).

    Raises:
        ConnectionError: If the socket is closed.
    """
    body = struct.pack("B", int(msg_type)) + payload
    header = struct.pack(">I", len(body))
    sock.sendall(header + body)


def recv_message(sock) -> tuple:
    """
    Receive a complete framed message from a socket.

    Returns:
        (MessageType, payload_bytes)

    Raises:
        ConnectionError: If the connection is closed or broken.
        ValueError: If the message exceeds MAX_MESSAGE_SIZE.
    """
    # Read 4-byte length header
    header = _recv_exact(sock, HEADER_LENGTH_SIZE)
    if header is None:
        raise ConnectionError("Connection closed while reading header")

    body_length = struct.unpack(">I", header)[0]

    # Validate message size to prevent memory exhaustion
    if body_length > MAX_MESSAGE_SIZE:
        raise ValueError(
            f"Message size {body_length} exceeds maximum {MAX_MESSAGE_SIZE}"
        )

    if body_length < 1:
        raise ValueError("Message body too short — missing type byte")

    # Read the full message body
    body = _recv_exact(sock, body_length)
    if body is None:
        raise ConnectionError("Connection closed while reading body")

    # Parse type and payload
    msg_type = MessageType(body[0])
    payload = body[1:]

    return msg_type, payload


def _recv_exact(sock, num_bytes: int) -> bytes:
    """
    Receive exactly `num_bytes` from the socket.

    Returns:
        The received bytes, or None if the connection was closed.
    """
    data = b""
    while len(data) < num_bytes:
        remaining = num_bytes - len(data)
        chunk = sock.recv(min(remaining, 65536))
        if not chunk:
            return None
        data += chunk
    return data


# ---------- Frame Serialization (replaces pickle) ----------


def encode_frame(frame_bytes: bytes, compression_level: int = 1) -> bytes:
    """
    Compress frame data for transmission using zlib.

    Uses fast compression (level 1) by default to maintain low latency.

    Args:
        frame_bytes: Raw JPEG-encoded frame bytes.
        compression_level: zlib compression level (1=fast, 9=best).

    Returns:
        Compressed frame data.
    """
    return zlib.compress(frame_bytes, level=compression_level)


def decode_frame(compressed: bytes) -> bytes:
    """
    Decompress received frame data.

    Args:
        compressed: zlib-compressed frame data.

    Returns:
        Original JPEG-encoded frame bytes.

    Raises:
        zlib.error: If data is corrupted.
    """
    return zlib.decompress(compressed)


# ---------- Control Event Serialization (replaces pickle) ----------

# Whitelist of allowed control event types (prevents injection)
VALID_EVENT_TYPES = {"MOUSE_MOVE", "MOUSE_CLICK", "KEY_PRESS"}


def encode_control(event: dict) -> bytes:
    """
    Serialize a control event to JSON bytes.

    This replaces pickle serialization to prevent Remote Code Execution
    (CWE-502: Deserialization of Untrusted Data).

    Args:
        event: Dictionary with 'type' key and event-specific data.

    Returns:
        UTF-8 encoded JSON bytes.

    Raises:
        ValueError: If the event type is not in the whitelist.
    """
    if event.get("type") not in VALID_EVENT_TYPES:
        raise ValueError(f"Invalid event type: {event.get('type')}")
    return json.dumps(event, separators=(",", ":")).encode("utf-8")


def decode_control(data: bytes) -> dict:
    """
    Deserialize a control event from JSON bytes with validation.

    Args:
        data: UTF-8 encoded JSON bytes.

    Returns:
        Validated event dictionary.

    Raises:
        ValueError: If the event type is not in the whitelist.
        json.JSONDecodeError: If the data is not valid JSON.
    """
    event = json.loads(data.decode("utf-8"))

    if not isinstance(event, dict):
        raise ValueError("Control event must be a JSON object")

    if event.get("type") not in VALID_EVENT_TYPES:
        raise ValueError(f"Invalid event type: {event.get('type')}")

    return event
