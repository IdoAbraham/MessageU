# messageu/server/constants.py
# Central place for protocol/version/limits (student‑friendly sized)


VERSION = 1
DEFAULT_PORT = 1357

# Filenames / network bind
MYPORT_FILENAME = "myport.info"
BIND_HOST = "0.0.0.0"
LISTEN_BACKLOG = 128
LOG_FORMAT = "%(levelname)s: %(message)s"

# Request codes
REQ_REGISTER = 600
REQ_LIST = 601
REQ_GET_PUBKEY = 602
REQ_SEND_MESSAGE = 603
REQ_PULL = 604


# Response codes
RESP_REGISTER_OK = 2100
RESP_LIST_OK = 2101
RESP_GET_PUBKEY_OK = 2102
RESP_SEND_OK = 2103
RESP_PULL_OK = 2104
RESP_ERROR = 9000


# Wire formats (little‑endian)
# ReqHeader: <16s B H I (client_id, version, code, payload_size)
# RespHeader: <B H I (version, code, payload_size)
REQUEST_HEADER_FORMAT = "<16sBHI"
RESPONSE_HEADER_FORMAT = "<BHI"


# Message types (per client logic; server stores as-is)
MSG_TYPE_REQ_SYM = 1   # "Request for symmetric key"
MSG_TYPE_SEND_SYM = 2   # "Send your symmetric key"
MSG_TYPE_TEXT = 3   # "Send a text message"
VALID_MSG_TYPES = (MSG_TYPE_REQ_SYM, MSG_TYPE_SEND_SYM, MSG_TYPE_TEXT)

# Bounds & limits
MAX_PAYLOAD = 8 * 8 * 1024
MAX_NAME = 255
PUBKEY_SIZE = 160
SOCKET_TIMEOUT_S = 10.0  # best‑effort timeouts (used in server)