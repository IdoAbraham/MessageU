# messageu/server/protocol.py
# Safe read/parse of framed messages + builders for responses

import socket
import struct
from typing import Tuple
import constants as c


# ——— socket helpers ———


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from socket or raise ConnectionError on EOF."""
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("connection closed")
        data.extend(chunk)
    return bytes(data)


# ——— request/response headers ———


def read_request(sock: socket.socket) -> Tuple[bytes, int, int, bytes]:
    """
    Parse one framed request.

    Returns:
        (client_id[16], version:int, code:int, payload:bytes)

    Raises:
        ConnectionError: if connection closes early
        ValueError: if payload_size exceeds MAX_PAYLOAD
    """
    hdr = _recv_exact(sock, struct.calcsize(c.REQUEST_HEADER_FORMAT))
    client_id, version, code, payload_size = struct.unpack(c.REQUEST_HEADER_FORMAT, hdr)
    if payload_size > c.MAX_PAYLOAD:
        raise ValueError("payload too large")
    payload = _recv_exact(sock, payload_size) if payload_size else b""
    return client_id, version, code, payload


def build_response(code: int, payload: bytes = b"", version: int = c.SERVER_VERSION) -> bytes:
    """Build a framed response (header + payload)"""
    hdr = struct.pack(c.RESPONSE_HEADER_FORMAT, version, code, len(payload))
    return hdr + payload
