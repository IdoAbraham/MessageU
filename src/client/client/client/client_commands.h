#pragma once
#include "common.h"

/**
 * High level client commands that send protocol requests (REGISTER, LIST, GET_PUBKEY, PULL, SEND_MESSAGE) and parse responses
 */

 /**
  * Result of LIST
  */
struct ClientListItem {
    unsigned char client_id[protocol::CLIENT_ID_LEN];
    std::string name;
};

/**
 * Result of GET_PUBKEY
 */
struct PubKeyResult {
    unsigned char client_id[protocol::CLIENT_ID_LEN];
    std::array<unsigned char, protocol::PUBKEY_LEN> pubkey;
};

/**
 * Result of SEND_MESSAGE
 */
struct SendMsgResult {
    unsigned char to_id[protocol::CLIENT_ID_LEN];
    unsigned int  message_id;
};

/**
 * A pulled message (from PULL)
 */
struct PulledMessage {
    unsigned char from_id[protocol::CLIENT_ID_LEN];
    unsigned int  message_id;
    unsigned char msg_type;
    std::vector<unsigned char> content;
    std::string sender_name;
};

/**
 * Resolve a username to a 16 byte ClientID using a LIST call
 * @param st Client state; must be registered
 * @param username Exact username to look up
 * @param[out] out_id Filled with the 16 byte client ID on success
 * @return true if found; false if not found or if @p st is not registered
 */
bool lookup_client_id_by_name(const ClientState& st, const std::string& username, unsigned char out_id[protocol::CLIENT_ID_LEN]);

/**
 * Resolve a client ID to a username within a provided directory snapshot
 * @param directory Vector of directory entries (from do_list()).
 * @param id 16 byte client ID to resolve
 * @param[out] out_name Set to the username if found
 * @return true if found; false otherwise
 */
bool lookup_username_in_directory(const std::vector<ClientListItem>& directory, const unsigned char id[protocol::CLIENT_ID_LEN], std::string& out_name);

/**
 * Sends REGISTER request and updates @p st with the assigned client ID
 * @param st Client state; on success, sets st.has_id=true and fills st.client_identity.client_id.
 * @param name Username to register (must be non-empty)
 * @throws std::runtime_error on invalid input, build failure, or protocol error
 * @throws boost::system::system_error on transport errors
 */
void do_register(ClientState& st, const std::string& name);

/**
 * Sends LIST request and returns all directory entries
 * @param st Client state; must be registered
 * @return Vector of directory entries (may be empty)
 * @throws std::runtime_error / boost::system::system_error on protocol/transport errors
 */
std::vector<ClientListItem> do_list(const ClientState& st);

/**
 * Sends GET_PUBKEY request for target_id.
 * @param st Client state; must be registered
 * @param target_id 16 byte client ID whose public key is requested
 * @return Parsed public key result
 * @throws std::runtime_error / boost::system::system_error on protocol/transport errors
 */
PubKeyResult do_get_pubkey(const ClientState& st,const unsigned char target_id[protocol::CLIENT_ID_LEN]);

/**
 * Sends PULL request and returns all pending messages
 * @param st Client state; must be registered
 * @return Vector of pulled messages (possibly empty)
 * @throws std::runtime_error / boost::system::system_error on protocol/transport errors
 */
std::vector<PulledMessage> do_pull(const ClientState& st);

/**
 * Convenience wrapper: PULL + resolve sender_name by performing one LIST request
 * @param st Client state; must be registered
 * @return Vector of pulled messages with sender_name set when found
 * @throws std::runtime_error / boost::system::system_error on protocol/transport errors
 */
std::vector<PulledMessage> do_pull_with_names(const ClientState& st);

/**
 * Sends SEND_MESSAGE request(to_id, msg_type, content)
 * @param st Client state; must be registered
 * @param to_id 16 byte destination client ID
 * @param msg_type Application message type (protocol::MSG_TYPE_*)
 * @param content Raw payload bytes (already encrypted)
 * @return Server acknowledgment containing the assigned message ID
 * @throws std::runtime_error / boost::system::system_error on protocol/transport errors
 */
SendMsgResult do_send_message(const ClientState& st, const unsigned char to_id[protocol::CLIENT_ID_LEN],unsigned char msg_type,
    const std::vector<unsigned char>& content);
