# messageu/server/storage_sqlite.py
import sqlite3
from datetime import datetime
import uuid
import threading
from typing import List, Tuple

import constants as c


class SqliteStorage:
    """
    SQLite storage for clients and queued messages
    """
    def __init__(self, path=c.DEFAULT_SQL_DB):
        """
        Open (or create) the SQLite database, set up a lock, and create tables
        Raises:
            sqlite3.Error: if the database cannot be opened
        """
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        self._init_tables()

    def _init_tables(self):
        """
        Create tables if they do not already exist and commit the changes
        Raises:
            sqlite3.Error: on SQL execution failure
        """
        cur = self._db.cursor()
        cur.executescript("""
        CREATE TABLE IF NOT EXISTS clients (
            ID BLOB PRIMARY KEY,
            UserName TEXT UNIQUE NOT NULL,
            PublicKey BLOB NOT NULL,
            LastSeen TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS messages (
            ID INTEGER PRIMARY KEY AUTOINCREMENT,
            ToClient BLOB NOT NULL,
            FromClient BLOB NOT NULL,
            Type INTEGER NOT NULL,
            Content BLOB NOT NULL
        );
        """)

        self._db.commit()

    # ——— clients ———
    def register(self, username: str, public_key: bytes) -> bytes:
        """
        Insert a new client and return its 16 byte ID
        Returns:
            bytes: The generated 16 byte client ID.
        Raises:
            ValueError: if the username already exists
        """
        new_cid = uuid.uuid4().bytes  # 16 bytes
        try:
            with self._lock:
                cur = self._db.cursor()
                cur.execute("INSERT INTO clients (ID,UserName,PublicKey,LastSeen) VALUES (?,?,?,?)",
                            (new_cid, username, sqlite3.Binary(public_key), datetime.now()))
                self._db.commit()
        except sqlite3.IntegrityError:
            raise ValueError("username already exists")
        return new_cid

    def list_clients(self, exclude_client_id: bytes) -> List[bytes]:
        """
        Return all clients except the requester
        Returns:
            list[tuple]: rows of (ID, UserName, PublicKey, LastSeen)
        """
        with self._lock:
            rows = self._db.execute("SELECT ID,UserName,PublicKey,LastSeen FROM clients WHERE ID<>?",
                                    (exclude_client_id,)).fetchall()
        self.update_last_seen(exclude_client_id)
        return rows

    def update_last_seen(self, client_id: bytes) -> None:
        """
        Set the LastSeen field of the given client to now
        """
        with self._lock:
            cur = self._db.cursor()
            cur.execute("UPDATE clients SET LastSeen=? WHERE ID=?", (datetime.now(), client_id))
            self._db.commit()

    def get_pubkey(self, client_id: bytes) -> Tuple[bytes, bytes]:
        """
        Returns:
            tuple[bytes, bytes] | None: (ID, PublicKey) if the client exists, otherwise None
        """
        with self._lock:
            row = self._db.execute("SELECT ID,PublicKey FROM clients WHERE ID=?", (client_id,)).fetchone()
        self.update_last_seen(client_id)
        return (row[0], row[1]) if row else None

    def add_message(self, to_id: bytes, from_id: bytes, msg_type: int, content_bytes: bytes) -> int:
        """
        Append a message to the queue and return its message id
        Returns:
            int: message id
        Raises:
            ValueError: if sender or recipient client ids are unknown
        """
        with self._lock:
            if not self._db.execute("SELECT 1 FROM clients WHERE ID=?", (to_id,)).fetchone():
                raise ValueError("unknown recipient id")
            if not self._db.execute("SELECT 1 FROM clients WHERE ID=?", (from_id,)).fetchone():
                raise ValueError("unknown sender id")
            cur = self._db.cursor()
            cur.execute("INSERT INTO messages(ToClient,FromClient,Type,Content) VALUES (?,?,?,?)",
                        (to_id, from_id, int(msg_type), sqlite3.Binary(content_bytes)))
            self._db.commit()
            msg_id = int(cur.lastrowid)
        self.update_last_seen(from_id)
        return msg_id

    def pull_messages(self, for_id: bytes) -> List[tuple]:
        """
        Pop and return all queued messages for the given recipient
        Returns:
            list[tuple]: rows of (ID, FromClient, Type, Content)
        """
        with self._lock:
            rows = self._db.execute(
                "SELECT ID, FromClient, Type, Content FROM messages WHERE ToClient=? ORDER BY ID",
                (for_id,)).fetchall()
            cur = self._db.cursor()
            cur.execute("DELETE FROM messages WHERE ToClient=?", (for_id,))
            self._db.commit()
        self.update_last_seen(for_id)
        return rows
