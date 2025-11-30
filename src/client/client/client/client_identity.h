#pragma once
#include "common.h"

/**
 * Load the identity from disk (me.info file) into a ClientIdentity
 * @param path Null-terminated path to the identity file (e.g., "me.info")
 * @param[out] out On success, populated with username, client_id, and private key text
 * @return true if the file exists and all fields are valid; false on I/O error or bad format
 * @details Validation performed:
 *  - Username must be non-empty after trimming
 *  - Client ID must be exactly 32 hex digits (decoded to 16 bytes)
 *  - Private key text must be non-empty; any subsequent lines are trimmed and appended
 */
bool load_identity_from(const char* path, ClientIdentity& out);

/**
 * Save a ClientIdentity to disk (overwrites the target file)
 * @param path Null-terminated path to write (e.g., "me.info")
 * @param id Identity to serialize. Client ID is written as 32 lowercase hex chars
 * @throws std::runtime_error on open/write failures
 * @post The file contains three lines: username, hex client ID, private key text
 */
void save_identity_to_or_throw(const char* path, const ClientIdentity& id);
