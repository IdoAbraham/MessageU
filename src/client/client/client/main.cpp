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
        // st.me.client_id was filled by do_register; no need to copy around
        // st.me.rsa_private_pem remains empty until we wire RSA generation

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
            std::cout << bytes16_to_hex(item.client_id) << "  " << item.name << "\n";
        }
    }
    catch (const std::exception& ex) {
        std::cout << "List failed: " << ex.what() << "\n";
    }
}

static void cmd_get_pubkey(ClientState&) { std::string id = read_line("ClientID (32 hex): "); std::cout << "[get-pubkey] not implemented yet (" << id << ")\n"; }
static void cmd_request_key(ClientState&) { std::string id = read_line("Peer ID (32 hex): "); std::cout << "[request-key] not implemented yet (" << id << ")\n"; }
static void cmd_send_key(ClientState&) { std::string id = read_line("Peer ID (32 hex): "); std::cout << "[send-key] not implemented yet (" << id << ")\n"; }
static void cmd_send_text(ClientState&) { std::string id = read_line("To (32 hex): "); std::string t = read_line("Text: "); std::cout << "[send-text] not implemented yet\n"; }
static void cmd_pull(ClientState&) { std::cout << "[pull] not implemented yet.\n"; }


int main() {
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
        // copy the whole identity struct (username, client_id, rsa_private_pem)
        client_state.client_identity = me_file;
        client_state.has_id = true;
        // (optional) comment this out if you want it silent:
        std::cout << "Loaded identity (already registered as " << client_state.client_identity.username << ")\n";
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
}
