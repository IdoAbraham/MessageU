#pragma once
#include <string>
#include <vector>
#include <limits>
#include "common.h"

// Build a full REGISTER request frame into out_bytes.
// Returns false if 'name' invalid (empty); otherwise true.
bool build_register_request(const ClientState& st, const std::string& name, std::vector<unsigned char>& out_bytes);

// Build an empty LIST request (payload size = 0). Returns false if not registered.
bool build_list_request(const ClientState& st, std::vector<unsigned char>& out_bytes);

// Build GET_PUBKEY request (payload = target client_id[16]).
// Returns false if not registered.
bool build_get_pubkey_request(const ClientState& st,
    const unsigned char target_id[protocol::CLIENT_ID_LEN],
    std::vector<unsigned char>& out_bytes);

// Build SEND_MESSAGE payload for a text message (type = MSG_TYPE_TEXT).
// Returns false if not registered or content too large.
bool build_send_text_request(const ClientState& st,
    const unsigned char to_id[protocol::CLIENT_ID_LEN],
    const std::string& text,
    std::vector<unsigned char>& out_bytes);

// Build empty PULL request (payload = 0). Returns false if not registered.
bool build_pull_request(const ClientState& st,
    std::vector<unsigned char>& out_bytes);
