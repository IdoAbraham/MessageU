#pragma once
#include "common.h"

/**
 * Builders for the protocols simple client -> server requests (REGISTER, LIST, GET_PUBKEY, PULL, SEND_MESSAGE)
 *
 * Each function serializes a complete request frame (header + payload) into an output byte vector.
 * All functions are synchronous and return false on invalid input or illegal state (e.g. not registered)
 */


 /**
  * Build a REGISTER request frame into out_bytes
  * Encodes the username and RSA public key
  * @param st client state (must be not registered yet)
  * @param name Username to register (non-empty ASCII/UTF-8, trimmed by caller)
  * @param[out] out_bytes Output vector receiving the full frame (cleared/filled by the builder)
  * @return true on success; false if name is empty, identity/private key is missing, or already registered
  */
bool build_register_request(const ClientState& st, const std::string& name, std::vector<unsigned char>& out_bytes);

/**
 * Build a LIST request (payload size = 0)
 * Requests the current directory/list of registered clients
 * @param st client state; must already be registered
 * @param[out] out_bytes Output vector receiving the full frame
 * @return true on success; false if the client is not registered
 */
bool build_list_request(const ClientState& st, std::vector<unsigned char>& out_bytes);

/**
 * Build a GET_PUBKEY request with a 16 byte target client ID as payload
 * @param st client state; must already be registered
 * @param target_id 16 byte target client ID (protocol::CLIENT_ID_LEN)
 * @param[out] out_bytes Output vector receiving the full frame
 * @return true on success; false if not registered
 */
bool build_get_pubkey_request(const ClientState& st, const unsigned char target_id[protocol::CLIENT_ID_LEN], std::vector<unsigned char>& out_bytes);

/**
 * Build a PULL request (payload size = 0)
 * Asks the server for pending messages for the current client
 * @param st client state; must already be registered
 * @param[out] out_bytes Output vector receiving the full frame
 * @return true on success; false if not registered.
 */
bool build_pull_request(const ClientState& st, std::vector<unsigned char>& out_bytes);

/**
 * Build a SEND_MESSAGE request: payload = ToID[16] + Type[1] + Content[N]
 * The caller provides the raw message content (already encrypted)
 * @param st client state; must already be registered
 * @param to_id 16 byte destination client ID (protocol::CLIENT_ID_LEN)
 * @param msg_type Application message type (see protocol::MSG_TYPE_*)
 * @param content Message payload bytes (length must satisfy protocol limits)
 * @param[out] out_bytes Output vector receiving the full frame
 * @return true on success; false if not registered or content too large
 */
bool build_send_message_request(const ClientState& st, const unsigned char to_id[protocol::CLIENT_ID_LEN], unsigned char msg_type,
    const std::vector<unsigned char>& content,
    std::vector<unsigned char>& out_bytes);