#pragma once
#include <string>
#include <vector> 
#include "common.h"

// Sends REGISTER. On success fills st.client_id and sets st.has_id = true.
// Throws std::runtime_error / Boost exception on any error.
void do_register(ClientState& st, const std::string& name);

struct ClientListItem {
    unsigned char client_id[protocol::CLIENT_ID_LEN];
    std::string   name;
};

// Sends LIST and returns all entries. Throws on any error.
std::vector<ClientListItem> do_list(const ClientState& st);

// Later you’ll add here too:
// bool/void do_get_pubkey(...);
// bool/void do_pull(...);
// bool/void do_send_text(...);
// etc.
