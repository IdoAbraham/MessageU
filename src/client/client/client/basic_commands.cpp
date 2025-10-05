#include "basic_commands.h"
#include "protocol_utils.h"
#include "crypto\RSAWrapper.h"
#include "crypto\Base64Wrapper.h"

bool build_register_request(const ClientState& st, const std::string& name, std::vector<unsigned char>& out) {
    if (name.empty())
        return false;
    if (st.has_id)
        return false; // already registered -> don't build REGISTER

    // Decode our private key (generated in main if first run)
    if (st.client_identity.rsa_private_pem.empty()) 
        return false;
    std::string private_key = Base64Wrapper::decode(st.client_identity.rsa_private_pem);

    // Derive public key (Crypto++ serialized format, expected ~160B)
    RSAPrivateWrapper myrsa(private_key.c_str(), (unsigned)private_key.size());
    std::string public_key = myrsa.getPublicKey();


	// if i want to add an assert here later for public_key.size() == protocol::PUBKEY_LEN
    // 
    // 
    // 
    // Payload: Name[255] + PublicKey[160]
    std::vector<unsigned char> payload;
    payload.reserve(protocol::NAME_LEN + protocol::PUBKEY_LEN);
    encode_name_255(name, payload);
    payload.insert(payload.end(), public_key.begin(), public_key.end());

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

bool build_get_pubkey_request(const ClientState& st, const unsigned char target_id[protocol::CLIENT_ID_LEN], std::vector<unsigned char>& out) {
    if (!st.has_id) 
        return false;

    // Payload: target client_id[16]
    std::vector<unsigned char> payload;
    payload.reserve(protocol::CLIENT_ID_LEN);
    payload.insert(payload.end(), target_id, target_id + protocol::CLIENT_ID_LEN);

    // Header: client_id[16] + ver(1) + code(2) + size(4)
    out.clear();
    out.reserve(protocol::CLIENT_ID_LEN + 1 + 2 + 4 + payload.size());

    // our own client id (not zeros like REGISTER)
    out.insert(out.end(), st.client_identity.client_id, st.client_identity.client_id + protocol::CLIENT_ID_LEN);

    out.push_back(protocol::VERSION);
    put_le16((unsigned short)protocol::REQ_GET_PUBKEY, out);
    put_le32((unsigned int)payload.size(), out);
    out.insert(out.end(), payload.begin(), payload.end());
    return true;
}

bool build_send_text_request(const ClientState& st,
    const unsigned char to_id[protocol::CLIENT_ID_LEN],
    const std::string& text,
    std::vector<unsigned char>& out)
{
    if (!st.has_id) 
        return false;
    const std::string& content = text; // no encryption yet
    if (content.size() > std::numeric_limits<unsigned int>::max()) 
        return false;


    // payload = ToID[16] + Type[1] + Size[4] + Content[N]
    std::vector<unsigned char> payload;
    payload.reserve(protocol::CLIENT_ID_LEN + 1 + 4 + content.size());
    payload.insert(payload.end(), to_id, to_id + protocol::CLIENT_ID_LEN);
    payload.push_back(protocol::MSG_TYPE_TEXT); // 3
    put_le32(static_cast<unsigned int>(content.size()), payload);
    payload.insert(payload.end(), content.begin(), content.end());

    // header
    out.clear();
    out.reserve(protocol::CLIENT_ID_LEN + 1 + 2 + 4 + payload.size());
    out.insert(out.end(), st.client_identity.client_id, st.client_identity.client_id + protocol::CLIENT_ID_LEN);
    out.push_back(protocol::VERSION);
    put_le16(static_cast<unsigned short>(protocol::REQ_SEND_MESSAGE), out);
    put_le32(static_cast<unsigned int>(payload.size()), out);

    // body
    out.insert(out.end(), payload.begin(), payload.end());
    return true;
}

bool build_pull_request(const ClientState& st, std::vector<unsigned char>& out)
{
    if (!st.has_id) return false;

    out.clear();
    out.reserve(protocol::CLIENT_ID_LEN + 1 + 2 + 4);
    out.insert(out.end(), st.client_identity.client_id, st.client_identity.client_id + protocol::CLIENT_ID_LEN);
    out.push_back(protocol::VERSION);
    put_le16(static_cast<unsigned short>(protocol::REQ_PULL), out);
    put_le32(0u, out); // empty payload
    return true;
}
