#pragma once
#include <string>
#include <cstdint>

struct ServerConfig {
    std::string host;
    uint16_t port;
};

// Load configuration from an explicit file path (e.g., ".\\server.info"). Returns true on success.
bool load_server_config(const char* file_path, ServerConfig& out);
