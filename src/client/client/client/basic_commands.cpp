#include "basic_commands.h"
#include "protocol_utils.h"

bool build_register_request(const ClientState& st, const std::string& name, std::vector<unsigned char>& out) {
    if (name.empty())
        return false;
    if (st.has_id)
        return false; // already registered -> don't build REGISTER

    // Payload: Name[255] + PublicKey[160 zeros] (real RSA later)
    std::vector<unsigned char> payload;
    payload.reserve(protocol::NAME_LEN + protocol::PUBKEY_LEN);
    encode_name_255(name, payload);
    payload.insert(payload.end(), protocol::PUBKEY_LEN, 0x00);

    // Header: client_id[16 zeros] + ver(1) + code(2) + size(4)
    out.clear();
    out.reserve(protocol::CLIENT_ID_LEN + 1 + 2 + 4 + payload.size());

    // *** always zeros for REGISTER ***
    out.insert(out.end(), protocol::CLIENT_ID_LEN, 0x00);

    out.push_back(protocol::VERSION);
    put_le16((unsigned short)protocol::REQ_REGISTER, out);
    put_le32((unsigned int)payload.size(), out);
    out.insert(out.end(), payload.begin(), payload.end());
    return true;
}

bool build_list_request(const ClientState& st, std::vector<unsigned char>& out) {
    if (!st.has_id)
        return false;  // must be registered

    // Header: client_id[16] + ver(1) + code(2) + size(4 = 0)
    out.clear();
    out.reserve(protocol::CLIENT_ID_LEN + 1 + 2 + 4);

    // client_id[16] (real ID now, not zeros like REGISTER)
    out.insert(out.end(), st.client_identity.client_id, st.client_identity.client_id + protocol::CLIENT_ID_LEN);

    out.push_back(protocol::VERSION);
    put_le16((unsigned short)protocol::REQ_LIST, out);
    put_le32(0u, out);  // empty payload
    return true;
}
