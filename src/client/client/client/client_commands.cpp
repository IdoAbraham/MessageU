#include "client_commands.h"
#include "basic_commands.h"
#include "tcp.h"
#include <vector>
#include <stdexcept>
#include <limits>

static constexpr unsigned int ANY_SIZE = std::numeric_limits<unsigned int>::max();

namespace { 

    struct RespHeader {
        unsigned char  ver;
        unsigned short code;
        unsigned int   size;
    };

    inline RespHeader read_response_header(TcpClient& tcp, unsigned short expected_code, unsigned int expected_size ) {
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
            throw std::runtime_error("server returned error");
        if (response.code != expected_code)
            throw std::runtime_error("unexpected response code");
        if (expected_size != ANY_SIZE && response.size != expected_size)
            throw std::runtime_error("unexpected body size");

        return response;
    }

} 

void do_register(ClientState& st, const std::string& name) {
    if (name.empty()) 
        throw std::runtime_error("name cannot be empty");

    // 1) Build full request frame
    std::vector<unsigned char> request;
    if (!build_register_request(st, name, request))
        throw std::runtime_error("failed to build register request");

	// 2) Connect to server, send request and read+validate response header
    TcpClient tcp(st.server_host, st.server_port);
    tcp.connect();
    tcp.write_all(request);
    auto rh = read_response_header(tcp, protocol::RESP_REGISTER_OK, protocol::CLIENT_ID_LEN);

    // 4) Read 16-byte client id
    std::vector<unsigned char> cid;
    tcp.read_exact(protocol::CLIENT_ID_LEN, cid);
    for (std::size_t i = 0; i < protocol::CLIENT_ID_LEN; ++i) 
        st.client_identity.client_id[i] = cid[i];
    st.has_id = true;

    tcp.close();
}

std::vector<ClientListItem> do_list(const ClientState& st) {
    if (!st.has_id) 
        throw std::runtime_error("not registered");

    // 1) Build request
    std::vector<unsigned char> request;
    if (!build_list_request(st, request))
        throw std::runtime_error("failed to build list request");

    TcpClient tcp(st.server_host, st.server_port);
    tcp.connect();
    tcp.write_all(request);
    auto rh = read_response_header(tcp, protocol::RESP_LIST_OK, ANY_SIZE);

    // 4) Read body and parse (each record is 16 + 255 bytes)
    const std::size_t REC_BYTES = protocol::CLIENT_ID_LEN + protocol::NAME_LEN; // 271
    std::vector<unsigned char> body;
    if (rh.size > 0) 
        tcp.read_exact(rh.size, body);

    if (rh.size % REC_BYTES != 0)
        throw std::runtime_error("malformed list body");

    std::vector<ClientListItem> out;
    for (std::size_t off = 0; off < rh.size; off += REC_BYTES) {
        ClientListItem item{};

        // copy ClientID (16)
        for (std::size_t i = 0; i < protocol::CLIENT_ID_LEN; ++i)
            item.client_id[i] = body[off + i];

        // decode Name[255]: take up to first NUL (ASCII only)
        const unsigned char* name_ptr = &body[off + protocol::CLIENT_ID_LEN];
        std::size_t nul = 0;
        while (nul < protocol::NAME_LEN && name_ptr[nul] != 0x00) ++nul;

        item.name.reserve(nul);
        for (std::size_t i = 0; i < nul; ++i) {
            unsigned char ch = name_ptr[i];
            item.name.push_back((ch <= 0x7F) ? char(ch) : '?');
        }

        out.push_back(item);
    }

    tcp.close();
    return out;
}

