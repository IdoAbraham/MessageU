#pragma once
#include "common.h"

struct ClientListItem {
    unsigned char client_id[protocol::CLIENT_ID_LEN];
    std::string name;
};

struct PubKeyResult {
    unsigned char client_id[protocol::CLIENT_ID_LEN];
    std::array<unsigned char, protocol::PUBKEY_LEN> pubkey;
};

struct SendTextResult {
    unsigned char to_id[protocol::CLIENT_ID_LEN];
    unsigned int  message_id;
};

struct PulledMessage {
    unsigned char from_id[protocol::CLIENT_ID_LEN];
    unsigned int  message_id;
    unsigned char msg_type;    // as stored by server (1/2/3...)
    std::vector<unsigned char> content; // raw bytes (text for MSG_TYPE_TEXT)
    std::string sender_name;
};

// Resolve a username to a 16-byte ClientID using LIST. Returns false if not found.
bool lookup_client_id_by_name(const ClientState& st, const std::string& username, unsigned char out_id[protocol::CLIENT_ID_LEN]);

// Returns true if found, fills out_name.
bool lookup_username_in_directory(const std::vector<ClientListItem>& directory, const unsigned char id[protocol::CLIENT_ID_LEN], std::string& out_name);

// Sends REGISTER. On success fills st.client_id and sets st.has_id = true.
// Throws std::runtime_error / Boost exception on any error.
void do_register(ClientState& st, const std::string& name);

// Sends LIST and returns all entries. Throws on any error.
std::vector<ClientListItem> do_list(const ClientState& st);

// Sends GET_PUBKEY(target_id). Throws on any error.
PubKeyResult do_get_pubkey(const ClientState& st,const unsigned char target_id[protocol::CLIENT_ID_LEN]);

// Sends PULL and returns all messages. Throws on any error.
std::vector<PulledMessage> do_pull(const ClientState& st);

// Wrapper: pull messages, then resolve sender_name for each (uses LIST once).
std::vector<PulledMessage> do_pull_with_names(const ClientState& st);

// Sends SEND_MESSAGE(to_id, msg_type, content). Throws on any error.
SendTextResult do_send_message(const ClientState& st, const unsigned char to_id[protocol::CLIENT_ID_LEN],unsigned char msg_type,
    const std::vector<unsigned char>& content);
