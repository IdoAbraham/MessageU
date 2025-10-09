# messageu/server/server.py

import os
import socket
import threading
import logging

import constants as c
import protocol as p
from storage_sqlite import SqliteStorage
from handler import Handler

logging.basicConfig(level=logging.INFO, format=c.LOG_FORMAT)


def handle_client(conn: socket.socket, addr, handler: Handler):
    """
    Serve a single TCP client until it closes or a parse error occurs
    """
    with conn:
        logging.info("conn from %s:%s", *addr)
        try:
            while True:
                try:
                    client_id, ver, code, payload = p.read_request(conn)

                    if ver != c.CLIENT_VERSION:
                        resp_code, resp_body = c.RESP_ERROR, b""
                    else:
                        resp_code, resp_body = handler.handle(client_id, code, payload)

                    conn.sendall(p.build_response(resp_code, resp_body))

                except (ConnectionError, EOFError, ValueError):
                    # client closed / parse error -> close
                    break
        finally:
            logging.info("conn closed %s:%s", *addr)


def _read_port_from_file(path: str, default_port: int) -> int:
    """
    Read a TCP port from a file, on any issue - log a warning and use default
    Returns:
         int: The configured port or default_port if the file/content is invalid
    """
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = f.read().strip()
            port = int(data)
            if not (c.MIN_PORT <= port <= c.MAX_PORT):
                raise ValueError("port out of range - must be between 1 and 65535")
            return port
    except (FileNotFoundError, PermissionError, IsADirectoryError, OSError):
        logging.warning("myport.info not accessible — using default port %d", default_port)
        return default_port
    except (ValueError, UnicodeDecodeError):
        logging.warning("myport.info invalid content — using default port %d", default_port)
        return default_port


def main():
    """
    Initialize storage/handler, bind a listening socket and accept clients
    """
    port_file = str(os.path.join(os.path.dirname(__file__), c.MYPORT_FILENAME))
    port = _read_port_from_file(port_file, c.DEFAULT_PORT)

    store = SqliteStorage(c.DEFAULT_SQL_DB)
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
