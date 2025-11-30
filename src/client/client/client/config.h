#pragma once
#include <string>
#include <cstdint>
#include <fstream>
#include <cctype>


/**
* Host/port pair for connecting to the MessageU server
*/
struct ServerConfig {
    std::string host;
    uint16_t port;
};

/**
 * Load server settings from a file(server.info) containing a single line "host:port"
 * @param file_path Null-terminated path to the config file (e.g., "server.info")
 * @param[out] out On success, filled with the parsed host and port
 * @return true if the file exists and the line is valid; false on I/O error or invalid format
 */
bool load_server_config(const char* file_path, ServerConfig& out);
