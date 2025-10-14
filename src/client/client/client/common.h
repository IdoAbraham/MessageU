#pragma once
#include <cstdint>
#include <string>
#include <unordered_map>
#include <array>
#include <vector>
#include <limits>
#include <stdexcept>
#include <iostream>
#include <cstring>  
#include <cstdlib> 
#include <fstream>

// ---------------- App constants ----------------
namespace app {                 
    constexpr const char* SERVER_INFO_FILE = "server.info";
    constexpr const char* ME_INFO_FILE = "me.info";
    constexpr std::size_t AES_KEY_SIZE = 16;
    constexpr std::size_t RESPONSE_HEADER_SIZE = 7;
    


    enum Menu : int {
        MENU_REGISTER = 110,
        MENU_LIST = 120,
        MENU_GET_PUBK = 130,
        MENU_PULL_MSG = 140,
        MENU_SEND_TXT = 150,
        MENU_REQ_AES = 151,
        MENU_SEND_AES = 152,
        MENU_EXIT = 0
    };
}
// ---------------- Protocol constants ----------------
namespace protocol {
    constexpr uint8_t  VERSION = 1;
    constexpr uint8_t  SERVER_VERSION1 = 1;
    constexpr uint8_t  SERVER_VERSION2 = 2;
    constexpr unsigned char MSG_TYPE_REQ_AES = 1;
    constexpr unsigned char MSG_TYPE_SEND_AES = 2;
    constexpr unsigned char MSG_TYPE_TEXT = 3;
    constexpr unsigned int ANY_SIZE = std::numeric_limits<unsigned int>::max();



    enum Req : uint16_t {
        REQ_REGISTER = 600,
        REQ_LIST = 601,
        REQ_GET_PUBKEY = 602,
        REQ_SEND_MESSAGE = 603,
        REQ_PULL = 604
    };
    enum Resp : uint16_t {
        RESP_REGISTER_OK = 2100,
        RESP_LIST_OK = 2101,
        RESP_GET_PUBKEY_OK = 2102,
        RESP_SEND_OK = 2103,
        RESP_PULL_OK = 2104,
        RESP_ERROR = 9000
    };

    constexpr std::size_t CLIENT_ID_LEN = 16;
    constexpr std::size_t NAME_LEN = 255;
    constexpr std::size_t PUBKEY_LEN = 160;
    constexpr std::size_t PROTOCOL_HEADER_SIZE = 23; // ClientID[16] + Ver[1] + Code[2] + Size[4]
	constexpr std::size_t REQUEST_MSG_MINI_HEADER = 21; // FromID[16] + MsgID[4] + Type[1]
    constexpr std::size_t RESPONSE_MSG_MINI_HEADER = 25; // ClientID[16] + MsgID[4] + Type[1] + Size[4]
}

/**
 * Local identity loaded from "me.info": username, binary ClientID, and private key text
 *
 * The private key is stored as text (e.g. PEM/base64) and later decoded by the crypto wrappers
 * The default constructor zeroes the 16 byte ClientID
 */
struct ClientIdentity {
    std::string   username;                               
    unsigned char client_id[protocol::CLIENT_ID_LEN];      
    std::string   rsa_private_pem;                         

    ClientIdentity() : username(), rsa_private_pem() {
        for (std::size_t i = 0; i < protocol::CLIENT_ID_LEN; ++i) 
            client_id[i] = 0;
    }
};
/**
 * Process wide client state: server endpoint, identity, and cached symmetric keys
 *
 * other_users_aes_keys maps 16 byte client IDs (hex string) to 16 byte AES keys
 * The key format is the raw 16 bytes (AES-128).
 */
struct ClientState {
    bool has_id;
    std::string  server_host;
    uint16_t server_port;
    ClientIdentity client_identity;
    std::unordered_map<std::string, std::array<unsigned char, 16>> other_users_aes_keys;

    ClientState() : has_id(false), server_host(), server_port(0), client_identity() {}
};
