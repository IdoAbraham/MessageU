#include "common.h"
#include "config.h"
#include "tcp.h" 
#include "client_commands.h"
#include "client_identity.h"
#include "text_utils.h"
#include "crypto/RSAWrapper.h"
#include "crypto/Base64Wrapper.h"
#include "crypto_utils.h"

/**
 * Read a line from stdin after printing a prompt
 * @param prompt C-string prompt to display before reading
 * @return The line as entered (without the trailing newline)
 */
static std::string read_line(const char* prompt) {
    std::cout << prompt;
    std::string s;
    std::getline(std::cin, s);
    return s;
}

/**
 * Print the interactive menu options
 */
static void print_menu() {
    std::cout <<
        "\nMessageU Client at your service.\n"
        "110) Register\n"
        "120) Request for clients list\n"
        "130) Request for public key\n"
        "140) Request for waiting messages\n"
        "150) Send a text message\n"
        "151) Send a request for symmetric key\n"
        "152) Send your symmetric key\n"
        "0) Exit client\n"
        "?\n";
}

/**
 * Read and parse a numeric menu choice from stdin
 * @return The parsed integer, or -1 if the line is empty or contains non-digits
 */
static int read_menu_choice() {
    std::string line = read_line("> ");
    if (line.empty()) 
        return -1;
    for (size_t i = 0; i < line.size(); ++i) {
        if (line[i] < '0' || line[i] > '9') 
            return -1; // non-digit → invalid
    }
    return std::atoi(line.c_str());
}

/**
 * REGISTER flow: send register request and persist identity to "me.info"
 * If st.has_id == false (not registered yet).
 * Writes three-line identity file (username, hex client_id, private key text)
 * @param st Client state (updated on success: st.has_id=true and client_id filled)
 */
static void cmd_register(ClientState& st) {
    if (st.has_id) {
        std::cout << "Error: already registered (me.info exists).\n";
        return;
    }

    std::string name = read_line("Enter user name: ");
    try {
        do_register(st, name);
        st.client_identity.username = name;
        save_identity_to_or_throw(app::ME_INFO_FILE, st.client_identity);
        std::cout << "Saved identity to " << app::ME_INFO_FILE << "\n";
        std::cout << "Registered.\n";
    }
    catch (const std::exception& ex) {
        std::cout << "Registration failed: " << ex.what() << "\n";
    }
}

/**
 * LIST flow: fetch and print the current directory of users
 * @param st Client state
 */
static void cmd_list(ClientState& st) {
    try {
        auto items = do_list(st);
        if (items.empty()) { 
            std::cout << "(no clients found)\n"; return; 
        }
        for (const auto& item : items) {
            std::cout << item.name << "\n";
        }
    }
    catch (const std::exception& ex) {
        std::cout << "List failed: " << ex.what() << "\n";
    }
}

/**
 * GET_PUBKEY flow: ask for a username, resolve to ClientID, then fetch public key
 * @param st Client state
 */
static void cmd_get_pubkey(ClientState& st) {
    std::string user = read_line("Get Public Key from (Username): ");
    unsigned char id[protocol::CLIENT_ID_LEN]{};
    try {
        if (!lookup_client_id_by_name(st, user, id)) {
            std::cout << "No such user.\n";
            return;
        }
        auto res = do_get_pubkey(st, id);
        std::cout << "Public key received\n";
    }
    catch (const std::exception& ex) {
        std::cout << "GetPubKey failed: " << ex.what() << "\n";
    }
}

/**
 * TEXT flow: prompt for username and text, AES-encrypt with cached key, SEND_MESSAGE(Type=3)
 * If no AES key exists for the chosen peer, prints a notice and aborts
 * @param st Client state
 */
static void cmd_send_text(ClientState& st) {
    std::string username = read_line("Send Message To (Username): ");
    unsigned char to_id[protocol::CLIENT_ID_LEN]{};

    try {
        if (!lookup_client_id_by_name(st, username, to_id)) {
            std::cout << "No such user.\n";
            return;
        }
        std::string text = read_line("Text: ");
        AESWrapper aes_for_peer;
        if (!try_make_aes_for_user(st, to_id, aes_for_peer)) {
            std::cout << "Unable to send message - no symmetric key with " << username << "\n";
            return;
        }

        // Encrypt & send as Type=3
        std::string cipher = aes_for_peer.encrypt(text.data(), (unsigned)text.size());
        std::vector<unsigned char> content(cipher.begin(), cipher.end());
        auto res = do_send_message(st, to_id, protocol::MSG_TYPE_TEXT, content);
        std::cout << "Sent encrypted message to " << username << "\n";

    }
    catch (const std::exception& ex) {
        std::cout << "Send failed: " << ex.what() << "\n";
    }
}

/**
 * PULL flow: retrieve pending messages and print each by type
 * @param st Client state
 * @details For each message:
 *  - Type=1 (REQ_AES): prints a fixed "Request for symmetric key" notice
 *  - Type=2 (SEND_AES): decrypts the RSA-wrapped AES key and caches it; prints status
 *  - Type=3 (TEXT): if an AES key exists for the sender, decrypts and prints plaintext;
 *                   otherwise prints an informative notice
 *  - Unknown type: prints an "unsupported message type"”" notice
 */
static void cmd_pull(ClientState& st) {
    try {
        const auto messages = do_pull_with_names(st);
        if (messages.empty()) { 
            std::cout << "(no messages)\n"; return; 
        }
        for (const auto& m : messages) {
            std::cout << "From: " << (m.sender_name.empty() ? "<unknown>" : m.sender_name) << "\n";
            // Type=1
            if (m.msg_type == protocol::MSG_TYPE_REQ_AES) { 
                std::cout << "Content:\nRequest for symmetric key\n";

            }
            // Type=2
            else if (m.msg_type == protocol::MSG_TYPE_SEND_AES) {
                if (!absorb_aes_key_from_ciphertext(st, m.from_id, m.content)) {
                    std::cout << "Content:\ninvalid symmetric key (ignored)\n";
                }
                else {
                    std::cout << "Content:\nsymmetric key received.\n";
                }

            }
            // Type=3
            else if (m.msg_type == protocol::MSG_TYPE_TEXT) {
                AESWrapper aes_for_sender;
                if (try_make_aes_for_user(st, m.from_id, aes_for_sender)) {
                    std::string plain = aes_for_sender.decrypt(reinterpret_cast<const char*>(m.content.data()),static_cast<unsigned>(m.content.size()));
                    std::cout << "Content:\n" << plain << "\n";
                }
                else {
                    std::cout << "Content:\ncan't decrypt message\n";
                }
            }
            // Fallback for unsupported/unknown types
            else {
                std::cout << "Content:\nunsupported message type ("<< static_cast<unsigned>(m.msg_type) << ") " << "\n";
            }

            std::cout << "-----<EOM>-----\n";
        }
    }
    catch (const std::exception& ex) {
        std::cout << "Pull failed: " << ex.what() << "\n";
    }
}

/**
 * REQ_AES flow: request a symmetric key from another user (SEND_MESSAGE Type=1 with empty content)
 * @param st Client state
 */
static void cmd_request_key(ClientState& st) {
std::string username = read_line("Request symmetric key from (Username): ");
    unsigned char to_id[protocol::CLIENT_ID_LEN]{};

    try {
        if (!lookup_client_id_by_name(st, username, to_id)) {
            std::cout << "No such user.\n";
            return;
        }
        std::vector<unsigned char> empty;
        auto res = do_send_message(st, to_id, protocol::MSG_TYPE_REQ_AES, empty);
        std::cout << "Sent key request to " << username << "\n";
    }
    catch (const std::exception& ex) {
        std::cout << "Request key failed: " << ex.what() << "\n";
    }
}

/**
 * SEND_AES flow: generate a fresh AES-128 key, encrypt it with the peer's RSA pubkey, and send (Type=2)
 * On success, the clear AES key is also cached locally for that peer
 * @param st Client state
 */
static void cmd_send_key(ClientState& st) {
    std::string username = read_line("Send symmetric key to (Username): ");
    unsigned char to_id[protocol::CLIENT_ID_LEN]{};

    try {
        if (!lookup_client_id_by_name(st, username, to_id)) {
            std::cout << "No such user.\n";
            return;
        }

        PubKeyResult pk = do_get_pubkey(st, to_id);

        // Generate fresh AES key and store it locally for this user
        unsigned char aes_key[app::AES_KEY_SIZE];
        AESWrapper::GenerateKey(aes_key, static_cast<unsigned int>(app::AES_KEY_SIZE));
        store_aes_key_for_user(st, to_id, aes_key);

        // RSA-encrypt the AES key with peer's public key
        RSAPublicWrapper peer_pub(reinterpret_cast<const char*>(pk.pubkey.data()), static_cast<unsigned int>(pk.pubkey.size()));
        std::string enc_key = peer_pub.encrypt(reinterpret_cast<const char*>(aes_key),static_cast<unsigned int>(app::AES_KEY_SIZE));

        // Send as Type=2
        std::vector<unsigned char> content(enc_key.begin(), enc_key.end());
        auto res = do_send_message(st, to_id, protocol::MSG_TYPE_SEND_AES, content);

        std::cout << "Sent symmetric key to " << username << "\n";
    }
    catch (const std::exception& ex) {
        std::cout << "Send key failed: " << ex.what() << "\n";
    }
}

/**
 * Program entry point: load config & identity, then run the interactive menu loop
 * @return Process exit code (0 on normal exit)
 * @details Startup sequence:
 *  1) Load server endpoint from "server.info" (host:port)
 *  2) Try to load "me.info"; if present, set st.has_id and identity fields
 *  3) Loop: print menu -> read choice -> dispatch cmd_* handlers.
 */
int main(){
    ClientState client_state;
    ServerConfig server_configuration;

    if (!load_server_config(app::SERVER_INFO_FILE, server_configuration)) {
        std::cerr << "ERROR: server.info missing/invalid. Place it next to the executable.\n";
        return 1; 
    }
    client_state.server_host = server_configuration.host;
    client_state.server_port = server_configuration.port;
    std::cout << "Server: " << client_state.server_host << ":" << client_state.server_port << "\n";
    ClientIdentity me_file;
    if (load_identity_from(app::ME_INFO_FILE, me_file)) {
        client_state.client_identity = me_file;
        client_state.has_id = true;
        std::cout << "Loaded identity (already registered as " << client_state.client_identity.username << ")\n";
    }

    else {
        // First run: create RSA and keep private key (Base64) in memory
        RSAPrivateWrapper rsa;
        std::string private_key = rsa.getPrivateKey();                 
        client_state.client_identity.rsa_private_pem = Base64Wrapper::encode(private_key);
    }

    while(true) {
        print_menu();
        int choice = read_menu_choice();

        switch (choice) {
        case app::MENU_REGISTER: cmd_register(client_state);      break;
        case app::MENU_LIST:     cmd_list(client_state);          break;
        case app::MENU_GET_PUBK: cmd_get_pubkey(client_state);    break;
        case app::MENU_PULL_MSG: cmd_pull(client_state);          break;
        case app::MENU_SEND_TXT: cmd_send_text(client_state);     break;
        case app::MENU_REQ_AES: cmd_request_key(client_state);    break;
        case app::MENU_SEND_AES: cmd_send_key(client_state);      break;
        case app::MENU_EXIT: std::cout << "Exiting....\n"; return 0;
        default: std::cout << "Unknown option.\n"; break;
        }
    }
}
