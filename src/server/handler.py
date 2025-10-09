# messageu/handler.py
import logging
import constants as c


class Handler:
    """
    Routes opcodes to simple handler methods.
    Every handler returns (resp_code:int, resp_payload:bytes).
    """
    def __init__(self, store):
        self.store = store
        self._handlers = {
            c.REQ_REGISTER:     "_handle_register",
            c.REQ_LIST:         "_handle_clist",
            c.REQ_GET_PUBKEY:   "_handle_get_pubkey",
            c.REQ_SEND_MESSAGE: "_handle_send_message",
            c.REQ_PULL:         "_handle_pull_message",
        }

    def handle(self, client_id: bytes, code: int, payload: bytes) -> tuple[int, bytes]:
        """Dispatch a single request to its handler"""
        name = self._handlers.get(code)
        if not name:
            logging.warning("unknown opcode %s from %s", code, client_id.hex())
            return c.RESP_ERROR, b""
        try:
            fn = getattr(self, name)
            return fn(client_id, payload)
        except ValueError:
            logging.warning("bad payload for opcode %s from %s (%s)", code, client_id.hex())
            return c.RESP_ERROR, b""

    # ───── helpers (payload encode/decode) ─────
    @staticmethod
    def _encode_name(name: str) -> bytes:
        """Encode ASCII name into fixed 255 bytes = name + NUL + zero padding."""
        b = name.encode('ascii', 'strict')
        if len(b) > c.MAX_NAME - 1:
            b = b[:c.MAX_NAME - 1]
        return b + b'\x00' + bytes(c.MAX_NAME - 1 - len(b))

    @staticmethod
    def _parse_register_payload(payload: bytes) -> tuple[str, bytes]:
        """Decode register payload: Name[255 NUL-terminated ASCII] + PublicKey[160]."""
        expect = c.MAX_NAME + c.PUBKEY_SIZE
        if len(payload) != expect:
            raise ValueError("register: bad payload length")
        name_raw = payload[:c.MAX_NAME]
        pubkey = payload[c.MAX_NAME:]

        nul = name_raw.find(b"\x00")
        if nul == -1:
            raise ValueError("register: name not NUL-terminated")
        name_bytes = name_raw[:nul]
        if not name_bytes:
            raise ValueError("register: empty name")
        try:
            name = name_bytes.decode('ascii')
        except UnicodeDecodeError:
            raise ValueError("register: name must be ASCII")
        return name, pubkey

    # ───── per-opcode handlers ─────

    def _handle_register(self, _client_id: bytes, payload: bytes) -> tuple[int, bytes]:
        """Create new client id; fail if name exists or key invalid."""
        name, pubkey = self._parse_register_payload(payload)
        try:
            new_cid = self.store.register(name, pubkey)
        except ValueError:
            return c.RESP_ERROR, b""
        logging.info("registered user '%s' as %s", name, new_cid.hex())
        return c.RESP_REGISTER_OK, new_cid

    def _handle_clist(self, client_id: bytes, payload: bytes) -> tuple[int, bytes]:
        """Return list of (ClientID + fixed 255-byte name), excluding requester."""
        if payload:
            return c.RESP_ERROR, b""
        clients = self.store.list_clients(client_id)
        # rec: (ID, UserName, PublicKey, LastSeen)
        body = b"".join(row[0] + self._encode_name(row[1]) for row in clients)
        return c.RESP_LIST_OK, body

    def _handle_get_pubkey(self, _client_id: bytes, payload: bytes) -> tuple[int, bytes]:
        """Return (ClientID + 160-byte pubkey) for the requested id."""
        if len(payload) != c.CLIENT_ID_LEN:
            return c.RESP_ERROR, b""
        got = self.store.get_pubkey(payload)
        if not got:
            return c.RESP_ERROR, b""
        cid_bytes, pubkey = got
        return c.RESP_GET_PUBKEY_OK, cid_bytes + pubkey

    def _handle_send_message(self, client_id: bytes, payload: bytes) -> tuple[int, bytes]:
        """
        Queue a message: ToID[16] + Type[1] + Size[4 LE] (= 21) + Content[Size].
        Length is fully verified here. Store enforces recipient/sender existence.
        """
        if len(payload) < c.REQUEST_HEADER_MSG_SIZE:
            return c.RESP_ERROR, b""
        to_id = payload[:c.CLIENT_ID_LEN]  # 0 - 15
        mtype = payload[c.CLIENT_ID_LEN]  # 16
        if mtype not in c.VALID_MSG_TYPES:
            return c.RESP_ERROR, b""
        size = int.from_bytes(payload[c.REQUEST_HEADER_START_SIZE:c.REQUEST_HEADER_MSG_SIZE], 'little')  # 17-21
        if c.REQUEST_HEADER_MSG_SIZE + size != len(payload):
            return c.RESP_ERROR, b""
        content = payload[c.REQUEST_HEADER_MSG_SIZE:]  # 21 - till end
        msg_id = self.store.add_message(to_id, client_id, mtype, content)
        # response payload = ToID[16] + MessageID[4 LE]
        logging.info("msg queued id=%d to=%s type=%d size=%d", msg_id, to_id.hex(), mtype, len(content))
        return c.RESP_SEND_OK, to_id + int(msg_id).to_bytes(4, 'little')

    def _handle_pull_message(self, client_id: bytes, payload: bytes) -> tuple[int, bytes]:
        """
        Return concatenated blocks for pending messages:
        [ FromID(16) | MsgID(4) | Type(1) | Size(4) | Content(Size) ]*
        """
        if payload:
            return c.RESP_ERROR, b""
        msgs = self.store.pull_messages(client_id)
        parts = []
        for m in msgs:
            # m: (ID, FromClient, Type, Content)
            msg_id = int(m[0])
            from_id = m[1]
            msg_type = int(m[2])
            content = m[3]
            parts.append(from_id)  # 16
            parts.append(msg_id.to_bytes(4, 'little'))  # 4
            parts.append(bytes([msg_type]))  # 1
            parts.append(len(content).to_bytes(4, 'little'))  # 4
            parts.append(content)  # N
        return c.RESP_PULL_OK, b"".join(parts)
