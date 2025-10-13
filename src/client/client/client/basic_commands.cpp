#include "basic_commands.h"
#include "protocol_utils.h"
#include "crypto/RSAWrapper.h"
#include "crypto/Base64Wrapper.h"

bool build_register_request(const ClientState& st, const std::string& name, std::vector<unsigned char>& out)
{
    if (name.empty())
        return false;
    if (st.has_id)
        return false; // already registered -> don't build REGISTER

    // Decode private key (generated in main if first run)
    if (st.client_identity.rsa_private_pem.empty()) 
        return false;
    std::string private_key = Base64Wrapper::decode(st.client_identity.rsa_private_pem);

    // Derive public key
    RSAPrivateWrapper myrsa(private_key.c_str(), (unsigned)private_key.size());
    std::string public_key = myrsa.getPublicKey();

    // Payload: Name[255] + PublicKey[160]
    std::vector<unsigned char> payload;
    payload.reserve(protocol::NAME_LEN + protocol::PUBKEY_LEN);
    encode_name_255(name, payload);
    payload.insert(payload.end(), public_key.begin(), public_key.end());

	// Header: client_id[16] + ver(1) + code(2) + size(4) + payload body (client_id=0 for REGISTER)
    append_header(nullptr, static_cast<unsigned short>(protocol::REQ_REGISTER), static_cast<unsigned int>(payload.size()), out);
    append_payload(payload, out);
    return true;
}

bool build_list_request(const ClientState& st, std::vector<unsigned char>& out)
{
    if (!st.has_id)
        return false;
    // Payload is empty
    append_header(st.client_identity.client_id, static_cast<unsigned short>(protocol::REQ_LIST), 0u, out);
    return true;
}

bool build_get_pubkey_request(const ClientState& st, const unsigned char target_id[protocol::CLIENT_ID_LEN], std::vector<unsigned char>& out)
{
    if (!st.has_id) 
        return false;

    // Payload: target client_id[16]
    std::vector<unsigned char> payload;
    payload.reserve(protocol::CLIENT_ID_LEN);
    payload.insert(payload.end(), target_id, target_id + protocol::CLIENT_ID_LEN);

    append_header(st.client_identity.client_id,static_cast<unsigned short>(protocol::REQ_GET_PUBKEY),
        static_cast<unsigned int>(payload.size()), out);
    append_payload(payload, out);
    return true;
}

bool build_send_message_request(const ClientState& st, const unsigned char to_id[protocol::CLIENT_ID_LEN], unsigned char msg_type,
    const std::vector<unsigned char>& content,
    std::vector<unsigned char>& out)
{
    if (!st.has_id)
        return false;
	if (content.size() > std::numeric_limits<unsigned int>::max()) // Too large
        return false;

    std::vector<unsigned char> payload;
	// Payload: ToID[16] + Type[1] + Size[4 LE] + Content[N]
    payload.reserve(protocol::REQUEST_MSG_MINI_HEADER + content.size());
    payload.insert(payload.end(), to_id, to_id + protocol::CLIENT_ID_LEN);
    payload.push_back(msg_type);
    put_le32(static_cast<unsigned int>(content.size()), payload);
    if (!content.empty())
        payload.insert(payload.end(), content.begin(), content.end());

    append_header(st.client_identity.client_id, static_cast<unsigned short>(protocol::REQ_SEND_MESSAGE),
        static_cast<unsigned int>(payload.size()), out);
    append_payload(payload, out);
    return true;
}


bool build_pull_request(const ClientState& st, std::vector<unsigned char>& out)
{
    if (!st.has_id) 
        return false;
	// Payload is empty
    append_header(st.client_identity.client_id, static_cast<unsigned short>(protocol::REQ_PULL), 0u, out);
    return true;
}
