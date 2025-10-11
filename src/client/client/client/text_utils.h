#pragma once
#include <string>

/**
 * Trim leading and trailing ASCII whitespace
 * @param s Input string
 * @return A new string with spaces, tabs, CR, and LF removed from both ends
 */
inline std::string trim(const std::string& s) {
    const char* ws = " \t\r\n";
    std::size_t b = s.find_first_not_of(ws);
    if (b == std::string::npos) return std::string();
    std::size_t e = s.find_last_not_of(ws);
    return s.substr(b, e - b + 1);
}
/**
 * Decode a 32 hex digit string into 16 bytes
 * @param hex Lowercase hex string of length 32 (0–9, a–f)
 * @param[out] out Output buffer of 16 bytes to receive the decoded value
 * @return true on success; false if length is not 32 or contains invalid hex
 */
inline bool hex_to_bytes16(const std::string& hex, unsigned char out[16]) {
    if (hex.size() != 32) return false;
    auto hv = [](char c)->int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
        };
    for (int i = 0; i < 16; ++i) {
        int hi = hv(hex[2 * i]), lo = hv(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return true;
}

/**
 * Encode arbitrary bytes into a lowercase hexadecimal string
 * @param data Pointer to the input buffer
 * @param len Number of bytes to encode
 * @return String of length 2*len with lowercase hex digits
 */
inline std::string bytes_to_hex(const unsigned char* data, std::size_t len) {
    static const char* HEX = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        unsigned char b = data[i];
        out[2 * i] = HEX[(b >> 4) & 0x0F];
        out[2 * i + 1] = HEX[b & 0x0F];
    }
    return out;
}
