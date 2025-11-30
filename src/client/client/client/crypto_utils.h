#pragma once
#include "common.h"
#include "text_utils.h"
#include "crypto/AESWrapper.h"
#include "crypto/RSAWrapper.h"
#include "crypto/Base64Wrapper.h"

/**
 * Store a 16 byte AES key for a specific peer (by 16 byte ClientID)
 * @param st Client state whose AES cache will be updated
 * @param id 16 byte peer ClientID (protocol::CLIENT_ID_LEN)
 * @param aes_key Raw 16 byte AES-128 key to store (app::AES_KEY_SIZE)
 * The key is saved under hex(id) in st.other_users_aes_keys, overwriting any previous key
 */
inline void store_aes_key_for_user(ClientState& st, const unsigned char id[protocol::CLIENT_ID_LEN], const unsigned char aes_key[app::AES_KEY_SIZE]) {
    std::string other_client_id = bytes_to_hex(id, protocol::CLIENT_ID_LEN);
    std::array<unsigned char, 16> stored_key{};
    std::memcpy(stored_key.data(), aes_key, app::AES_KEY_SIZE);
    st.other_users_aes_keys[std::move(other_client_id)] = stored_key;
}

/**
 * Look up an existing AES key for a peer and construct an AESWrapper
 * @param st Client state containing the cached AES keys
 * @param id 16 byte peer ClientID (protocol::CLIENT_ID_LEN) whose key to use
 * @param[out] out_aes On success, initialized with the found 16 byte key
 * @return true if a key exists for id and out_aes was initialized; false otherwise
 */
inline bool try_make_aes_for_user(const ClientState& st, const unsigned char id[protocol::CLIENT_ID_LEN], AESWrapper& out_aes) {
    std::string other_client_id = bytes_to_hex(id, protocol::CLIENT_ID_LEN);
    auto found = st.other_users_aes_keys.find(other_client_id);
    if (found == st.other_users_aes_keys.end()) 
        return false;
    out_aes = AESWrapper(found->second.data(), (unsigned)app::AES_KEY_SIZE);
    return true;
}

/**
 * Decrypt an RSA-wrapped AES key and cache it under the sender's ClientID.
 * @param state client state (must contain our RSA private key in Base64 text)
 * @param sender_id 16 byte sender ClientID (used as the cache key)
 * @param ciphertext RSA-encrypted vector that should decrypt to exactly 16 bytes (AES-128 key)
 * @return true if decryption succeeded and the plaintext length was exactly 16; false otherwise
 * @details Uses the RSA private key from state.client_identity.rsa_private_pem (Base64-encoded)
 *          On success, calls store_aes_key_for_user(state, sender_id, …)
 */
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