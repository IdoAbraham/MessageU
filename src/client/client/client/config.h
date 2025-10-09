#pragma once
#include <string>
#include <cstdint>
#include <fstream>
#include <cctype>

struct ServerConfig {
    std::string host;
    uint16_t port;
};

// Load configuration from a file path (e.g., "server.info"). Returns true on success.
bool load_server_config(const char* file_path, ServerConfig& out);
