#pragma once
#include "common.h"

// Build a full REGISTER request frame into out_bytes.
// Returns false if 'name' invalid (empty); otherwise true.
bool build_register_request(const ClientState& st, const std::string& name, std::vector<unsigned char>& out_bytes);

// Build an empty LIST request (payload size = 0). Returns false if not registered.
bool build_list_request(const ClientState& st, std::vector<unsigned char>& out_bytes);

// Build GET_PUBKEY request (payload = target client_id[16]).
// Returns false if not registered.
bool build_get_pubkey_request(const ClientState& st, const unsigned char target_id[protocol::CLIENT_ID_LEN], std::vector<unsigned char>& out_bytes);

// Build empty PULL request (payload = 0). Returns false if not registered.
bool build_pull_request(const ClientState& st, std::vector<unsigned char>& out_bytes);

// Build SEND_MESSAGE request (payload = ToID[16] + Type[1] + Size[4] + Content[N]). Returns false if not registered or content too large.
bool build_send_message_request(const ClientState& st, const unsigned char to_id[protocol::CLIENT_ID_LEN], unsigned char msg_type,
    const std::vector<unsigned char>& content,
    std::vector<unsigned char>& out_bytes);