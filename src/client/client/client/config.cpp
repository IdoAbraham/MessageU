#include "config.h"
#include "text_utils.h"

/**
 * Parse a decimal TCP port string with range checks
 * @param s ASCII decimal string representing the port (digits only)
 * @param[out] out Parsed port number on success
 * @return true on success; false if empty/too long (>5), contains non-digits, is 0, or > 65535
 */
static bool parse_port(const std::string& s, uint16_t& out){
    if (s.empty() || s.size() > 5) return false;
    unsigned long val = 0;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (!std::isdigit(static_cast<unsigned char>(s[i]))) 
            return false;
        val = val * 10u + (unsigned long)(s[i] - '0');
        if (val > 65535ul) 
            return false;
    }
    if (val == 0ul) 
        return false;
    out = static_cast<uint16_t>(val);
    return true;
}

bool load_server_config(const char* path, ServerConfig& out){
    std::ifstream in(path);
    if (!in) 
        return false;

    std::string line;
    if (!std::getline(in, line)) 
        return false;
    line = trim(line);

    if (line.empty()) 
        return false;

    std::size_t colon = line.find(':');
    if (colon != std::string::npos){
        std::string host = trim(line.substr(0, colon));
        std::string port_s = trim(line.substr(colon + 1));
        uint16_t port = 0;
        if (host.empty() || !parse_port(port_s, port)) 
            return false;
        out.host = host;
        out.port = port;
        return true;
    }
    return false;
}
