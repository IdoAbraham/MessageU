#include "basic_commands.h"
#include "client_commands.h"
#include "tcp.h"
#include "text_utils.h"

static constexpr unsigned int ANY_SIZE = std::numeric_limits<unsigned int>::max();

namespace { 

    struct RespHeader {
        unsigned char  ver;
        unsigned short code;
        unsigned int   size;
    };

    inline RespHeader read_response_header(TcpClient& tcp, unsigned short expected_code, unsigned int expected_size) {
        std::vector<unsigned char> hdr;
        tcp.read_exact(7, hdr);
        if (hdr.size() != 7)
            throw std::runtime_error("bad header size");

        RespHeader response{
            hdr[0],
            static_cast<unsigned short>(static_cast<unsigned>(hdr[1]) | (static_cast<unsigned>(hdr[2]) << 8)),
            static_cast<unsigned int>(static_cast<unsigned>(hdr[3]) | (static_cast<unsigned>(hdr[4]) << 8)
                              | (static_cast<unsigned>(hdr[5]) << 16) | (static_cast<unsigned>(hdr[6]) << 24))
        };

        // validation
        if (response.ver != protocol::VERSION)
            throw std::runtime_error("response version mismatch");
        if (response.code == protocol::RESP_ERROR)
            throw std::runtime_error("server responded with an error");
        if (response.code != expected_code)
            throw std::runtime_error("unexpected response code");
        if (expected_size != ANY_SIZE && response.size != expected_size)
            throw std::runtime_error("unexpected body size");

        return response;
    }

    static inline std::vector<unsigned char>send_request_and_read_body(const ClientState& st, const std::vector<unsigned char>& request,
            unsigned short expected_code,
            unsigned int   expected_size)
    {
        if (!st.tcp) 
            throw std::runtime_error("connection not initialized");
        st.tcp->write_all(request);

        auto rh = read_response_header(*st.tcp, expected_code, expected_size);

        std::vector<unsigned char> body;
        if (rh.size > 0) st.tcp->read_exact(rh.size, body);
        return body;
    }

} 

void do_register(ClientState& st, const std::string& name) {
    if (name.empty()) 
        throw std::runtime_error("name cannot be empty");

    // 1) Build full request frame
    std::vector<unsigned char> request;
    if (!build_register_request(st, name, request))
        throw std::runtime_error("failed to build register request");

    auto payload_body = send_request_and_read_body(st, request,protocol::RESP_REGISTER_OK, protocol::CLIENT_ID_LEN);

    if (payload_body.size() != protocol::CLIENT_ID_LEN)
        throw std::runtime_error("short body");

    for (std::size_t i = 0; i < protocol::CLIENT_ID_LEN; ++i) 
        st.client_identity.client_id[i] = payload_body[i];
    st.has_id = true;

}

std::vector<ClientListItem> do_list(const ClientState& st) {
    if (!st.has_id) 
        throw std::runtime_error("not registered");

    // 1) Build request
    std::vector<unsigned char> request;
    if (!build_list_request(st, request))
        throw std::runtime_error("failed to build list request");

    auto payload_body = send_request_and_read_body(st, request ,protocol::RESP_LIST_OK, ANY_SIZE);


    // 4) Read body and parse (each record is 16 + 255 bytes)
    const std::size_t REC_BYTES = protocol::CLIENT_ID_LEN + protocol::NAME_LEN; // 271

    if (payload_body.size() % REC_BYTES != 0)
        throw std::runtime_error("malformed list body");

    std::vector<ClientListItem> out;
    for (std::size_t off = 0; off < payload_body.size(); off += REC_BYTES) {
        ClientListItem item{};

        // copy ClientID (16)
        for (std::size_t i = 0; i < protocol::CLIENT_ID_LEN; ++i)
            item.client_id[i] = payload_body[off + i];

        // decode Name[255]: take up to first NUL (ASCII only)
        const unsigned char* name_ptr = &payload_body[off + protocol::CLIENT_ID_LEN];
        std::size_t nul = 0;
        while (nul < protocol::NAME_LEN && name_ptr[nul] != 0x00) ++nul;

        item.name.reserve(nul);
        for (std::size_t i = 0; i < nul; ++i) {
            unsigned char ch = name_ptr[i];
            item.name.push_back((ch <= 0x7F) ? char(ch) : '?');
        }

        out.push_back(item);
    }
    return out;
}

bool lookup_client_id_by_name(const ClientState& st, const std::string& username, unsigned char out_id[protocol::CLIENT_ID_LEN])
{
    if (!st.has_id) 
        return false;
    auto items = do_list(st);                 // may throw; let caller handle if desired
    for (const auto& it : items) {
        if (it.name == username) {
            for (std::size_t i = 0; i < protocol::CLIENT_ID_LEN; ++i)
                out_id[i] = it.client_id[i];
            return true;
        }
    }
    return false; // not found
}

bool lookup_username_in_directory(const std::vector<ClientListItem>& directory, const unsigned char id[protocol::CLIENT_ID_LEN], std::string& out_name)
{
    for (const auto& entry : directory) {
        bool same_id = true;
        for (std::size_t i = 0; i < protocol::CLIENT_ID_LEN; ++i) {
            if (entry.client_id[i] != id[i]) { 
                same_id = false; break; 
            }
        }
        if (same_id) { 
            out_name = entry.name; return true; 
        }
    }
    return false;
}

PubKeyResult do_get_pubkey(const ClientState& st,
    const unsigned char target_id[protocol::CLIENT_ID_LEN]) {
    if (!st.has_id) 
        throw std::runtime_error("not registered");

    // 1) build request
    std::vector<unsigned char> request;
    if (!build_get_pubkey_request(st, target_id, request))
        throw std::runtime_error("failed to build get-pubkey request");

    // 2) send + read body in one go (helper does connect/write/read header/close)
    const unsigned int BODY_SIZE = static_cast<unsigned int>(protocol::CLIENT_ID_LEN + protocol::PUBKEY_LEN);
    auto payload_body = send_request_and_read_body(st, request, protocol::RESP_GET_PUBKEY_OK, BODY_SIZE);

    // 3) parse body: [0..15]=echoed id, [16..175]=pubkey (160B)
    if (payload_body.size() != BODY_SIZE)
        throw std::runtime_error("short body");

    PubKeyResult res{};
    for (std::size_t i = 0; i < protocol::CLIENT_ID_LEN; ++i)
        res.client_id[i] = payload_body[i];

    for (std::size_t i = 0; i < protocol::PUBKEY_LEN; ++i)
        res.pubkey[i] = payload_body[protocol::CLIENT_ID_LEN + i];

    return res;
}

SendTextResult do_send_text(const ClientState& st, const unsigned char to_id[protocol::CLIENT_ID_LEN], const std::string& text)
{
    if (!st.has_id) 
        throw std::runtime_error("not registered");

    std::vector<unsigned char> request;
    if (!build_send_text_request(st, to_id, text, request))
        throw std::runtime_error("failed to build send-text request");

    // response payload must be: ToID[16] + MessageID[4]
    const unsigned int BODY = static_cast<unsigned int>(protocol::CLIENT_ID_LEN + 4);
    auto payload_body = send_request_and_read_body(st, request, protocol::RESP_SEND_OK, BODY);

    if (payload_body.size() != BODY)
        throw std::runtime_error("short body");

    SendTextResult res{};
    for (std::size_t i = 0; i < protocol::CLIENT_ID_LEN; ++i)
        res.to_id[i] = payload_body[i];

    res.message_id = static_cast<unsigned int>(
        (static_cast<unsigned>(payload_body[16])) |
        (static_cast<unsigned>(payload_body[17]) << 8) |
        (static_cast<unsigned>(payload_body[18]) << 16) |
        (static_cast<unsigned>(payload_body[19]) << 24)
        );
    return res;
}

std::vector<PulledMessage> do_pull(const ClientState& st)
{
    if (!st.has_id) 
        throw std::runtime_error("not registered");

    std::vector<unsigned char> request;
    if (!build_pull_request(st, request))
        throw std::runtime_error("failed to build pull request");

    // body is variable: records of From[16] + MsgID[4] + Type[1] + Size[4] + Content[N]
    auto payload_body = send_request_and_read_body(st, request, protocol::RESP_PULL_OK, ANY_SIZE);

    std::vector<PulledMessage> out;
    std::size_t off = 0;
    while (off < payload_body.size()) {
        if (off + protocol::CLIENT_ID_LEN + 4 + 1 + 4 > payload_body.size())
            throw std::runtime_error("truncated pull record header");

        PulledMessage m{};

        // FromID[16]
        for (std::size_t i = 0; i < protocol::CLIENT_ID_LEN; ++i)
            m.from_id[i] = payload_body[off + i];
        off += protocol::CLIENT_ID_LEN;

        // MsgID[4 LE]
        unsigned int mid =
            (static_cast<unsigned>(payload_body[off])) |
            (static_cast<unsigned>(payload_body[off + 1]) << 8) |
            (static_cast<unsigned>(payload_body[off + 2]) << 16) |
            (static_cast<unsigned>(payload_body[off + 3]) << 24);
        m.message_id = mid;
        off += 4;

        // Type[1]
        m.msg_type = payload_body[off];
        off += 1;

        // Size[4 LE]
        unsigned int size =
            (static_cast<unsigned>(payload_body[off])) |
            (static_cast<unsigned>(payload_body[off + 1]) << 8) |
            (static_cast<unsigned>(payload_body[off + 2]) << 16) |
            (static_cast<unsigned>(payload_body[off + 3]) << 24);
        off += 4;

        if (off + size > payload_body.size())
            throw std::runtime_error("truncated pull content");

        // Content[N]
        m.content.assign(payload_body.begin() + off, payload_body.begin() + off + size);
        off += size;

        out.push_back(std::move(m));
    }

    if (off != payload_body.size())
        throw std::runtime_error("extra bytes after pull records");

    return out;
}

std::vector<PulledMessage> do_pull_with_names(const ClientState& st)
{
    // 1) pull 
    auto msgs = do_pull(st);

    // 2) get one directory snapshot (LIST omits requester)
    auto directory = do_list(st);

    // 3) resolve names
    for (auto& m : msgs) {
        std::string name;
        bool found = lookup_username_in_directory(directory, m.from_id, name);
        if (found) 
            m.sender_name = std::move(name);
        else       
            m.sender_name.clear(); // or leave empty; your call
    }
    return msgs;
}

