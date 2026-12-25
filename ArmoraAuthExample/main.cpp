#include <iostream>
#include <string>
#include <ArmoraAuth/auth.hpp>

// Replace these with your Armora Auth dashboard application credentials
static const std::string APP_NAME    = "YOUR_APP_NAME";
static const std::string OWNER_ID    = "YOUR_OWNER_ID";
static const std::string APP_SECRET  = "YOUR_APP_SECRET";
static const std::string APP_VERSION = "1.0";
static const std::string AUTH_URL    = "https://auth.armora.online";

int main() {
    Armora::api ArmoraApp(APP_NAME, OWNER_ID, APP_SECRET, APP_VERSION, AUTH_URL);

    std::cout << "[*] Initializing Armora Auth...\n";
    ArmoraApp.init();
    if (!ArmoraApp.response.success) {
        std::cerr << "[-] Init failed: " << ArmoraApp.response.message << "\n";
        return 1;
    }
    std::cout << "[+] Initialized: " << ArmoraApp.app_data.displayName
              << " (v" << ArmoraApp.app_data.version << ")\n";

    if (ArmoraApp.check_for_update()) {
        std::cout << "[!] Update available: " << ArmoraApp.app_data.downloadLink << "\n";
    }

    std::cout << "\nSelect auth mode:\n"
              << "  1) Username + Password\n"
              << "  2) License Key\n"
              << "Choice: ";
    int choice = 0;
    std::cin >> choice;

    if (choice == 1) {
        std::string user, pass;
        std::cout << "Username: ";
        std::cin >> user;
        std::cout << "Password: ";
        std::cin >> pass;
        ArmoraApp.login(user, pass);
    } else if (choice == 2) {
        std::string key;
        std::cout << "License Key: ";
        std::cin >> key;
        ArmoraApp.license(key);
    } else {
        std::cerr << "[-] Invalid option.\n";
        return 1;
    }

    if (!ArmoraApp.response.success) {
        std::cerr << "[-] Auth failed: " << ArmoraApp.response.message << "\n";
        return 1;
    }

    std::cout << "\n[+] Authenticated!\n"
              << "    Username : " << ArmoraApp.user_data.username << "\n"
              << "    HWID     : " << ArmoraApp.user_data.hwid << "\n"
              << "    IP       : " << ArmoraApp.user_data.ip << "\n";

    for (const auto& sub : ArmoraApp.user_data.subscriptions) {
        std::cout << "    Sub      : " << sub.name << " (Expires: " << sub.expiry << ")\n";
    }

    // Optional: verify active session & start background watchdog
    ArmoraApp.check();
    ArmoraApp.start_watchdog();

    std::cout << "\n[*] Session active. Press Enter to logout and exit...\n";
    std::cin.ignore();
    std::cin.get();

    ArmoraApp.logout();
    return 0;
}
