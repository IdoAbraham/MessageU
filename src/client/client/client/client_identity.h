#pragma once
#include <string>
#include "common.h"

// Reads/writes the 3-line me.info format.
// 1) username (ASCII), 2) client id (32 hex), 3) RSA private key (may be empty initially)
bool load_identity_from(const char* path, ClientIdentity& out);
void save_identity_to_or_throw(const char* path, const ClientIdentity& id);
