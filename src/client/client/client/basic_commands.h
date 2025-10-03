#pragma once
#include <string>
#include <vector>
#include "common.h"

// Build a full REGISTER request frame into out_bytes.
// Returns false if 'name' invalid (empty); otherwise true.
bool build_register_request(const ClientState& st, const std::string& name, std::vector<unsigned char>& out_bytes);

// Build an empty LIST request (payload size = 0). Returns false if not registered.
bool build_list_request(const ClientState& st, std::vector<unsigned char>& out_bytes);