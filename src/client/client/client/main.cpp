#include <iostream>
#include <string>
#include <cstring>  
#include <cstdlib>  
#include "common.h"
#include "config.h"
#include "tcp.h" 
#include "client_commands.h"
#include "client_identity.h"
#include"text_utils.h"
#include "crypto\RSAWrapper.h"
#include "crypto\Base64Wrapper.h"
#include "crypto_utils.h"

// ---------- helpers ----------
// read a full line safely
static std::string read_line(const char* prompt) {
    std::cout << prompt;
    std::string s;
    std::getline(std::cin, s);
    return s;
}

static void print_menu() {
    std::cout <<
        "\nMessageU Client at your service.\n"
        "110) Register\n"
        "120) Request for clients list\n"
        "130) Request for public key\n"
        "140) Request for waiting messages\n"
        "150) Send a text message\n"
        "151) Send a request for symmetric key\n"
        "152)  Send your symmetric key\n"
        "0) Exit client\n"
        "?\n";
}
// parse an int menu choice from a line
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

// ---------- commands ----------
static void cmd_register(ClientState& st) {
    if (st.has_id) {
        std::cout << "Error: already registered (me.info exists).\n";
        return;
    }

    std::string name = read_line("Enter user name (ASCII): ");
    try {
        // perform REGISTER (this should fill st.me.client_id and set st.has_id = true)
        do_register(st, name);

        // make sure username is set in the identity we persist
        st.client_identity.username = name;

        // write 3-line me.info (throws on failure in your implementation)
        save_identity_to_or_throw(app::ME_INFO_FILE, st.client_identity);

        std::cout << "Saved identity to " << app::ME_INFO_FILE << "\n";
        std::cout << "Registered.\n";
    }
    catch (const std::exception& ex) {
        std::cout << "Registration failed: " << ex.what() << "\n";
    }
}

static void cmd_list(ClientState& st) {
    try {
        auto items = do_list(st);
        if (items.empty()) { 
            std::cout << "(no clients found)\n"; return; 
        }

        for (const auto& item : items) {
            std::cout << bytes_to_hex(item.client_id, protocol::CLIENT_ID_LEN) << "  " << item.name << "\n";
        }
    }
    catch (const std::exception& ex) {
        std::cout << "List failed: " << ex.what() << "\n";
    }
}

static void cmd_get_pubkey(ClientState& st) {
    std::string user = read_line("Get Public Key from (Username): ");
    unsigned char id[protocol::CLIENT_ID_LEN]{};
    try {
        if (!lookup_client_id_by_name(st, user, id)) {
            std::cout << "No such user.\n";
            return;
        }
        auto res = do_get_pubkey(st, id);
        std::cout << "User: " << user << "\n"
                  << "PK:   (" << bytes_to_hex(res.pubkey.data(), res.pubkey.size()) << ")\n";
    }
    catch (const std::exception& ex) {
        std::cout << "GetPubKey failed: " << ex.what() << "\n";
    }
}

static void cmd_send_text(ClientState& st) {
    std::string user = read_line("Send Message To: ");
    unsigned char to_id[protocol::CLIENT_ID_LEN]{};

    try {
        if (!lookup_client_id_by_name(st, user, to_id)) {
            std::cout << "No such user.\n";
            return;
        }
        std::string text = read_line("Text: ");
        auto res = do_send_text(st, to_id, text);
        std::cout << "Sent message " << res.message_id<< " to " << user << "\n";
    }
    catch (const std::exception& ex) {
        std::cout << "Send failed: " << ex.what() << "\n";
    }
}

static void cmd_pull(ClientState& st) {
    try {
        const auto messages = do_pull_with_names(st);
        if (messages.empty()) { 
            std::cout << "(no messages)\n"; return; 
        }
        for (const auto& m : messages) {
            std::cout << "From: " << (m.sender_name.empty() ? "<unknown>" : m.sender_name) << "\n";

            if (m.msg_type == protocol::MSG_TYPE_REQ_AES) {
                // Type=1 → print the fixed text (assignment)
                std::cout << "Content:\nRequest for symmetric key\n";

            }
            else if (m.msg_type == protocol::MSG_TYPE_SEND_AES) {
                // Type=2 → decrypt & store, then print the fixed text
                if (!absorb_aes_key_from_ciphertext(st, m.from_id, m.content)) {
                    std::cout << "Content:\ninvalid symmetric key (ignored)\n";
                }
                else {
                    std::cout << "Content:\nsymmetric key received.\n";
                }

            }
            else if (m.msg_type == protocol::MSG_TYPE_TEXT) {
                // Type=3 → (for now) show as-is; in Step 6 we’ll decrypt if key exists
                std::cout << "Content:\n"
                    << std::string(m.content.begin(), m.content.end()) << "\n";
            }

            std::cout << "-----<EOM>-----\n";
        }
    }
    catch (const std::exception& ex) {
        std::cout << "Pull failed: " << ex.what() << "\n";
    }
}

static void cmd_request_key(ClientState&) { std::string id = read_line("Peer ID (32 hex): "); std::cout << "[request-key] not implemented yet (" << id << ")\n"; }
static void cmd_send_key(ClientState&) { std::string id = read_line("Peer ID (32 hex): "); std::cout << "[send-key] not implemented yet (" << id << ")\n"; }


int main() {
    ClientState client_state;
    ServerConfig server_configuration;

    if (!load_server_config(app::SERVER_INFO_FILE, server_configuration)) {
        std::cerr << "ERROR: server.info missing/invalid. Place it next to the executable.\n";
        return 1; 
    }
    client_state.server_host = server_configuration.host;
    client_state.server_port = server_configuration.port;
    TcpClient tcp(client_state.server_host, client_state.server_port);
    try{
        tcp.connect();
    }
    catch (const std::exception& ex) {
        std::cerr << "ERROR: cannot connect to server " << client_state.server_host << ":" << client_state.server_port << " (" << ex.what() << ")\n";
        return 1;
	}
    client_state.tcp = &tcp;
    std::cout << "Server: " << client_state.server_host << ":" << client_state.server_port << "\n";
    ClientIdentity me_file;
    if (load_identity_from(app::ME_INFO_FILE, me_file)) {
        // copy the whole identity struct (username, client_id, rsa_private_pem)
        client_state.client_identity = me_file;
        client_state.has_id = true;
        // (optional) comment this out if you want it silent:
        std::cout << "Loaded identity (already registered as " << client_state.client_identity.username << ")\n";
    }

    else {
        // First run: create RSA and keep private key (Base64) in memory
        RSAPrivateWrapper rsa;
        std::string private_key = rsa.getPrivateKey();                 
        client_state.client_identity.rsa_private_pem = Base64Wrapper::encode(private_key);
    }

    for (;;) {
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
    tcp.close();
}
