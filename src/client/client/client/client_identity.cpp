#include "client_identity.h"
#include "text_utils.h"

bool load_identity_from(const char* path, ClientIdentity& out) {
    std::ifstream in(path);
    if (!in) return false;

    std::string line1, line2, line3;
    if (!std::getline(in, line1)) return false;
    if (!std::getline(in, line2)) return false;
    if (!std::getline(in, line3)) return false;

    line1 = trim(line1); 
    line2 = trim(line2); 
    if (line1.empty()) 
        return false;

    // Decode 32 hex client ID -> 16 bytes
    unsigned char cid[protocol::CLIENT_ID_LEN];
    if (!hex_to_bytes16(line2, cid))
        return false;

    if (line3.empty())
        return false;

    out.username = line1;
    for (std::size_t i = 0; i < protocol::CLIENT_ID_LEN; ++i)
        out.client_id[i] = cid[i];

    // Allow multi line private key: read remaining lines, trim, and append (no newlines)
    std::string key_b64 = trim(line3);
    for (std::string extra; std::getline(in, extra);)
        key_b64 += trim(extra);
    if (key_b64.empty()) return false;

    out.rsa_private_pem = key_b64;
    return true;
}

void save_identity_to_or_throw(const char* path, const ClientIdentity& id) {
    std::ofstream out(path, std::ios::trunc);
    if (!out) 
        throw std::runtime_error("cannot open me.info for write");
    out << id.username << "\n";
    out << bytes_to_hex(id.client_id, protocol::CLIENT_ID_LEN) << "\n";
    out << id.rsa_private_pem << "\n";
    if (!out) 
        throw std::runtime_error("failed writing me.info");
}
