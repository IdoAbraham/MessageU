#pragma once
#include "common.h"
#include "text_utils.h"
#include "crypto/AESWrapper.h"
#include "crypto/RSAWrapper.h"
#include "crypto/Base64Wrapper.h"

// Store a 16-byte AES key for a given user ID (16 bytes).
inline void store_aes_key_for_user(ClientState& st, const unsigned char id[protocol::CLIENT_ID_LEN], const unsigned char aes_key[app::AES_KEY_SIZE]) {
    std::string other_client_id = bytes_to_hex(id, protocol::CLIENT_ID_LEN);
    std::array<unsigned char, 16> stored_key{};
    std::memcpy(stored_key.data(), aes_key, app::AES_KEY_SIZE);
    st.other_users_aes_keys[std::move(other_client_id)] = stored_key;
}

// Try to create an aes for a given user ID (16 bytes).
inline bool try_make_aes_for_user(const ClientState& st, const unsigned char id[protocol::CLIENT_ID_LEN], AESWrapper& out_aes) {
    std::string other_client_id = bytes_to_hex(id, protocol::CLIENT_ID_LEN);
    auto found = st.other_users_aes_keys.find(other_client_id);
    if (found == st.other_users_aes_keys.end()) 
        return false;
    out_aes = AESWrapper(found->second.data(), (unsigned)app::AES_KEY_SIZE);
    return true;
}

// Decrypt an RSA-wrapped AES key (Type=2) and store it for sender_id.
// Returns true on success (valid 16B key), false otherwise.
inline bool absorb_aes_key_from_ciphertext(ClientState& state,
    const unsigned char sender_id[protocol::CLIENT_ID_LEN],
    const std::vector<unsigned char>& ciphertext) {
    if (state.client_identity.rsa_private_pem.empty()) return false;

    const std::string private_key = Base64Wrapper::decode(state.client_identity.rsa_private_pem);
    RSAPrivateWrapper my_rsa(private_key.c_str(), static_cast<unsigned>(private_key.size()));

    const std::string aes_plain = my_rsa.decrypt(reinterpret_cast<const char*>(ciphertext.data()),static_cast<unsigned>(ciphertext.size()));
    if (aes_plain.size() != app::AES_KEY_SIZE) 
        return false;

    store_aes_key_for_user(state, sender_id, reinterpret_cast<const unsigned char*>(aes_plain.data()));
    return true;
}