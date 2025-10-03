# messageu/server/server.py

import os
import socket
import threading
import logging

import constants as c
import protocol as p
from storage import InMemoryStore
from handler import Handler

logging.basicConfig(level=logging.INFO, format=c.LOG_FORMAT)


# ───────── per-connection loop ─────────

def handle_client(conn: socket.socket, addr, handler: Handler):
    with conn:  # auto-close
        logging.info("conn from %s:%s", *addr)
        try:
            conn.settimeout(c.SOCKET_TIMEOUT_S)
            client_id, ver, code, payload = p.read_request(conn)

            # Optional version gate
            if ver != c.VERSION:
                resp_code, resp_body = c.RESP_ERROR, b""
            else:
                resp_code, resp_body = handler.handle(client_id, code, payload)

            conn.sendall(p.build_response(resp_code, resp_body))

        except (socket.timeout, ConnectionError, ValueError):
            # if failed try to send response error
            try:
                conn.sendall(p.build_response(c.RESP_ERROR))
            except OSError:
                pass
        finally:
            logging.info("conn closed %s:%s", *addr)


# ───────── startup helpers ─────────

def _read_port_from_file(path: str, default_port: int) -> int:
    """Try to read a port from file; warn (don’t crash) and return default on any error."""
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = f.read().strip()
            port = int(data)
            if not (1 <= port <= 65535):
                raise ValueError("port out of range - must be between 1 and 65535")
            return port
    except (FileNotFoundError, PermissionError, IsADirectoryError, OSError):
        logging.warning("myport.info not accessible — using default port %d", default_port)
        return default_port
    except (ValueError, UnicodeDecodeError):
        logging.warning("myport.info invalid content — using default port %d", default_port)
        return default_port


def main():
    """Create store/handler, bind socket,and creates thread per connection."""
    port_file = str(os.path.join(os.path.dirname(__file__), c.MYPORT_FILENAME))
    port = _read_port_from_file(port_file, c.DEFAULT_PORT)

    store = InMemoryStore()
    handler = Handler(store)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((c.BIND_HOST, port))
        srv.listen(c.LISTEN_BACKLOG)
        logging.info("listening on %s:%d", c.BIND_HOST, port)
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle_client, args=(conn, addr, handler), daemon=True).start()


if __name__ == '__main__':
    main()
