# messageu/handler.py
import logging
import constants as c


class Handler:
    """
    Route opcodes to per operation handlers and build response tuples
    """
    def __init__(self, store):
        """
        Keep a reference to the storage and map opcodes to handlers
        """
        self.store = store
        self._handlers = {
            c.REQ_REGISTER:     "_handle_register",
            c.REQ_LIST:         "_handle_clist",
            c.REQ_GET_PUBKEY:   "_handle_get_pubkey",
            c.REQ_SEND_MESSAGE: "_handle_send_message",
            c.REQ_PULL:         "_handle_pull_message",
        }

    def handle(self, client_id: bytes, code: int, payload: bytes) -> tuple[int, bytes]:
        """
        Dispatch a single request to the appropriate handler
        Returns:
            (resp_code: int, resp_payload: bytes)
        Raises:
            None (errors are converted to RESP_ERROR with empty payload)
        """
        handler_name = self._handlers.get(code)
        if not handler_name:
            logging.warning("unknown opcode %s from %s", code, client_id.hex())
            return c.RESP_ERROR, b""
        try:
            handler_function = getattr(self, handler_name)
            return handler_function(client_id, payload)
        except ValueError:
            logging.warning("bad payload for opcode %s from %s (%s)", code, client_id.hex())
            return c.RESP_ERROR, b""

    @staticmethod
    def _encode_name(name: str) -> bytes:
        """
        Encode an ASCII username into 255 bytes: name + NUL + zero padding
        Returns:
            bytes: Fixed-length 255-byte representation
        Raises:
            UnicodeEncodeError: if name contains non-ASCII characters
        """
        ascii_bytes = name.encode('ascii', 'strict')
        if len(ascii_bytes) > c.MAX_NAME - 1:
            ascii_bytes = ascii_bytes[:c.MAX_NAME - 1]
        return ascii_bytes + b'\x00' + bytes(c.MAX_NAME - 1 - len(ascii_bytes))

    @staticmethod
    def _parse_register_payload(payload: bytes) -> tuple[str, bytes]:
        """
        Parse register payload into (username, public_key)
        Returns:
            tuple[str, bytes]: (ASCII username, 160-byte public key)
        Raises:
            ValueError: if length is wrong, NUL is missing, name empty/non-ASCII
        """
        expected_len = c.MAX_NAME + c.PUBKEY_SIZE
        if len(payload) != expected_len:
            raise ValueError("register: bad payload length")
        name_raw = payload[:c.MAX_NAME]
        pubkey = payload[c.MAX_NAME:]

        nul_index = name_raw.find(b"\x00")
        if nul_index == -1:
            raise ValueError("register: name not NUL-terminated")
        name_bytes = name_raw[:nul_index]
        if not name_bytes:
            raise ValueError("register: empty name")
        try:
            name = name_bytes.decode('ascii')
        except UnicodeDecodeError:
            raise ValueError("register: name must be ASCII")
        return name, pubkey

    # ───── per-opcode handlers ─────

    def _handle_register(self, _client_id: bytes, payload: bytes) -> tuple[int, bytes]:
        """
        Register a new user and return the assigned client ID
        Returns:
            tuple[int, bytes]: (RESP_REGISTER_OK, client_id) on success; RESP_ERROR otherwise
        Raises:
            None (errors are converted to RESP_ERROR with empty payload)
        """
        name, pubkey = self._parse_register_payload(payload)
        try:
            new_cid = self.store.register(name, pubkey)
        except ValueError:
            return c.RESP_ERROR, b""
        logging.info("registered user '%s' as %s", name, new_cid.hex())
        return c.RESP_REGISTER_OK, new_cid

    def _handle_clist(self, client_id: bytes, payload: bytes) -> tuple[int, bytes]:
        """
        Return the list of other clients (ClientID + username)
        Returns:
            tuple[int, bytes]: (RESP_LIST_OK, payload) or RESP_ERROR on bad payload
        """
        if payload:
            return c.RESP_ERROR, b""
        clients = self.store.list_clients(client_id)
        # rec: (ID, UserName, PublicKey, LastSeen)
        body = b"".join(row[0] + self._encode_name(row[1]) for row in clients)
        return c.RESP_LIST_OK, body

    def _handle_get_pubkey(self, _client_id: bytes, payload: bytes) -> tuple[int, bytes]:
        """
        Return the (ClientID + public key) for a requested client ID
        Returns:
            tuple[int, bytes]: (RESP_GET_PUBKEY_OK, payload) or RESP_ERROR if unknown/invalid
        """
        if len(payload) != c.CLIENT_ID_LEN:
            return c.RESP_ERROR, b""
        result = self.store.get_pubkey(payload)
        if not result:
            return c.RESP_ERROR, b""
        cid_bytes, pubkey = result
        return c.RESP_GET_PUBKEY_OK, cid_bytes + pubkey

    def _handle_send_message(self, client_id: bytes, payload: bytes) -> tuple[int, bytes]:
        """
        Validate and queue a message to another client
        Returns:
            tuple[int, bytes]: (RESP_SEND_OK, ToID+MessageID) or RESP_ERROR on validation failure
        Raises:
            None (storage may raise ValueError which results in RESP_ERROR)
        """
        if len(payload) < c.REQUEST_HEADER_MSG_SIZE:
            return c.RESP_ERROR, b""
        to_id = payload[:c.CLIENT_ID_LEN]  # 0 - 15
        msg_type = payload[c.CLIENT_ID_LEN]  # 16
        if msg_type not in c.VALID_MSG_TYPES:
            return c.RESP_ERROR, b""
        size = int.from_bytes(payload[c.REQUEST_HEADER_START_SIZE:c.REQUEST_HEADER_MSG_SIZE], 'little')  # 17-21
        if c.REQUEST_HEADER_MSG_SIZE + size != len(payload):
            return c.RESP_ERROR, b""
        content = payload[c.REQUEST_HEADER_MSG_SIZE:]  # 21 - till end
        msg_id = self.store.add_message(to_id, client_id, msg_type, content)
        # response payload = ToID[16] + MessageID[4 LE]
        logging.info("msg queued id=%d to=%s type=%d size=%d", msg_id, to_id.hex(), msg_type, len(content))
        return c.RESP_SEND_OK, to_id + int(msg_id).to_bytes(4, 'little')

    def _handle_pull_message(self, client_id: bytes, payload: bytes) -> tuple[int, bytes]:
        """
        Return concatenated blocks describing all pending messages for the caller
        Returns:
            tuple[int, bytes]: (RESP_PULL_OK, payload) or RESP_ERROR on bad payload
        """
        if payload:
            return c.RESP_ERROR, b""
        messages = self.store.pull_messages(client_id)
        response_parts = []
        for msg in messages:
            # msg: (ID, FromClient, Type, Content)
            msg_id = int(msg[0])
            from_id = msg[1]
            msg_type = int(msg[2])
            content = msg[3]
            response_parts.append(from_id)  # 16
            response_parts.append(msg_id.to_bytes(4, 'little'))  # 4
            response_parts.append(bytes([msg_type]))  # 1
            response_parts.append(len(content).to_bytes(4, 'little'))  # 4
            response_parts.append(content)  # N
        return c.RESP_PULL_OK, b"".join(response_parts)
