# messageu/server/protocol.py
# Safe read/parse of framed messages + builders for responses

import socket
import struct
from typing import Tuple
import constants as c


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """
    Read exactly n bytes from the socket or raise error
    Returns:
        bytes: Exactly n received
    Raises:
        ConnectionError: if the connection closes before enough bytes arrive
    """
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
    Parse a single framed request from the socket
    Returns:
        tuple: (client_id[16 bytes], version: int, code: int, payload: bytes)

    Raises:
        ConnectionError: if the connection closes early
        ValueError: if payload_size exceeds MAX_PAYLOAD
    """
    header = _recv_exact(sock, struct.calcsize(c.REQUEST_HEADER_FORMAT))
    client_id, version, code, payload_size = struct.unpack(c.REQUEST_HEADER_FORMAT, header)
    if payload_size > c.MAX_PAYLOAD:
        raise ValueError("payload too large")
    payload = _recv_exact(sock, payload_size) if payload_size else b""
    return client_id, version, code, payload


def build_response(code: int, payload: bytes = b"", version: int = c.SERVER_VERSION) -> bytes:
    """
    Build a framed response (header + payload) to send back to the client
    Returns:
        bytes: response bytes (header followed by payload).
    """
    header = struct.pack(c.RESPONSE_HEADER_FORMAT, version, code, len(payload))
    return header + payload
