#pragma once
#include <vector>
#include <string>
#include "common.h"

// Encode 16-bit little-endian
inline void put_le16(unsigned short v, std::vector<unsigned char>& out) {
    out.push_back((unsigned char)(v & 0xFF));
    out.push_back((unsigned char)((v >> 8) & 0xFF));
}

// Encode 32-bit little-endian
inline void put_le32(unsigned int v, std::vector<unsigned char>& out) {
    out.push_back((unsigned char)(v & 0xFF));
    out.push_back((unsigned char)((v >> 8) & 0xFF));
    out.push_back((unsigned char)((v >> 16) & 0xFF));
    out.push_back((unsigned char)((v >> 24) & 0xFF));
}

// ASCII -> fixed 255 bytes: name + NUL + zero padding
inline void encode_name_255(const std::string& name, std::vector<unsigned char>& out) {
    std::size_t n = name.size();
    if (n > protocol::NAME_LEN - 1) n = protocol::NAME_LEN - 1;
    for (std::size_t i = 0; i < n; ++i) {
        unsigned char ch = (unsigned char)name[i];
        if (ch > 0x7F) ch = '?'; // defensive: server expects ASCII
        out.push_back(ch);
    }
    out.push_back(0x00); // NUL terminator
    while (out.size() % protocol::NAME_LEN != 0) out.push_back(0x00);
}
