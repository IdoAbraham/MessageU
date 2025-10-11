#pragma once
#include "common.h"

/**
 * Append a 16-bit unsigned integer in little endian order
 * @param v Value to encode
 * @param[out] out Target byte vector to append into
 */
inline void put_le16(unsigned short v, std::vector<unsigned char>& out) {
    out.push_back((unsigned char)(v & 0xFF));
    out.push_back((unsigned char)((v >> 8) & 0xFF));
}

 /**
  * Append a 32-bit unsigned integer in little-endian order
  * @param v Value to encode
  * @param[out] out Target byte vector to append into
  */
 inline void put_le32(unsigned int v, std::vector<unsigned char>& out) {
    out.push_back((unsigned char)(v & 0xFF));
    out.push_back((unsigned char)((v >> 8) & 0xFF));
    out.push_back((unsigned char)((v >> 16) & 0xFF));
    out.push_back((unsigned char)((v >> 24) & 0xFF));
}

 /**
  * Append a username as a fixed 255-byte field: ASCII bytes, NUL terminator, then zero-padding.
  * @param name Source string; non-ASCII bytes are replaced with '?'
  * @param[out] out Target byte vector to append into; padded so the last appended segment is exactly 255 bytes
  * @note If @p name is longer than 254 bytes, it is truncated to fit a trailing NUL
  */
 inline void encode_name_255(const std::string& name, std::vector<unsigned char>& out) {
    std::size_t n = name.size();
    if (n > protocol::NAME_LEN - 1) n = protocol::NAME_LEN - 1;
    for (std::size_t i = 0; i < n; ++i) {
        unsigned char ch = (unsigned char)name[i];
        if (ch > 0x7F) ch = '?';
        out.push_back(ch);
    }
    out.push_back(0x00); // NUL terminator
    while (out.size() % protocol::NAME_LEN != 0) out.push_back(0x00);
}

 /**
 * Start a request frame: ClientID[16] + Version[1] + Code[2LE] + PayloadSize[4LE].
 * @param client_id 16 byte client ID; if nullptr, inserts 16 zeroes (used for REGISTER)
 * @param code Protocol request code (protocol::Req)
 * @param payload_size Size in bytes of the payload that will follow
 * @param[out] out Output vector; cleared, reserved, and filled with the serialized header
 */
inline void append_header(const unsigned char client_id[protocol::CLIENT_ID_LEN], unsigned short code, unsigned int payload_size,
    std::vector<unsigned char>& out) {
    out.clear();
    out.reserve(protocol::CLIENT_ID_LEN + 1 + 2 + 4 + payload_size);
    if (client_id)
        out.insert(out.end(), client_id, client_id + protocol::CLIENT_ID_LEN);
    else
        out.insert(out.end(), protocol::CLIENT_ID_LEN, 0x00); // REGISTER 
    out.push_back(protocol::VERSION);
    put_le16(code, out);
    put_le32(payload_size, out);
}
/**
 * Append a payload buffer to the frame
 * @param payload Bytes to append after the header
 * @param[out] out Frame buffer to receive the payload
 */
inline void append_payload(const std::vector<unsigned char>& payload, std::vector<unsigned char>& out) {
    if (!payload.empty())
        out.insert(out.end(), payload.begin(), payload.end());
}
