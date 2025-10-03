# messageu/server/storage.py
# Minimal in‑memory store (simple dicts) – easy to replace later with SQLite

from datetime import datetime, timezone
import uuid
import threading
import constants as c


class ClientRecord:
    def __init__(self, client_id: bytes, username: str, public_key: bytes, last_seen: datetime):
        self.client_id = client_id
        self.username = username
        self.public_key = public_key
        self.last_seen = last_seen


class InMemoryStore:
    def __init__(self) -> None:
        """Thread safe in memory storage"""
        self._clients_by_id: dict[bytes, ClientRecord] = {}
        self._id_by_name: dict[str, bytes] = {}
        self._lock = threading.Lock()
        self._messages = []  # list of dicts: {'to': bytes16, 'from': bytes16, 'id': int, 'type': int, 'content': bytes}
        self._next_msg_id = 1

    # ——— clients ———
    def register(self, username: str, public_key: bytes) -> bytes:
        """Create a new client id. Raises ValueError if name exists or key size wrong."""
        with self._lock:
            if username in self._id_by_name:
                raise ValueError("username already exists")
            if len(public_key) != c.PUBKEY_SIZE:
                raise ValueError(f"public key must be {c.PUBKEY_SIZE} bytes")
            cid = uuid.uuid4().bytes  # 16 bytes
            rec = ClientRecord(cid, username, public_key, datetime.now(timezone.utc))
            self._clients_by_id[cid] = rec
            self._id_by_name[username] = cid
            return cid

    def list_clients(self, exclude_client_id: bytes):
        """Return all clients except the requester."""
        with self._lock:
            return [rec for rec in self._clients_by_id.values() if rec.client_id != exclude_client_id]

    def get_pubkey(self, client_id_bytes: bytes):
        """Return (client_id, public_key) or None if unknown id."""
        with self._lock:
            rec = self._clients_by_id.get(client_id_bytes)
            if rec is None:
                return None
            return rec.client_id, rec.public_key

    def add_message(self, to_id: bytes, from_id: bytes, msg_type: int, content_bytes: bytes) -> int:
        """
           Append a message to the queue.
           Ensure both recipient and sender are registered.
           """
        with self._lock:
            if to_id not in self._clients_by_id:
                raise ValueError("unknown recipient id")
            if from_id not in self._clients_by_id:
                raise ValueError("unknown sender id")
            if msg_type not in c.VALID_MSG_TYPES:
                raise ValueError("invalid message type")
            mid = self._next_msg_id
            self._next_msg_id += 1
            self._messages.append({'to': to_id, 'from': from_id, 'id': mid, 'type': msg_type, 'content': content_bytes})
            return mid

    def pull_messages(self, for_id: bytes):
        """Pop and return all queued messages for a recipient."""
        with self._lock:
            out = [m for m in self._messages if m['to'] == for_id]
            if out:
                self._messages = [m for m in self._messages if m['to'] != for_id]
            return out

