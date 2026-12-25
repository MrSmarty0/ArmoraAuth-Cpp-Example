#include <iostream>
#include <string>

#include <ArmoraAuth/auth.hpp>
#include <Obf/obfusheader.h>
#include <Obf/skStr.h>
#include <Protection/HardenedAuth.hpp>

int main() {
    // 1. Start anti-debug / .text integrity watchdog & hide main thread from debuggers
    HardenedAuth::HideCurrentThreadFromDebugger();
    HardenedAuth::StartHardenedWatchdog();

    // 2. Decrypt application credentials at runtime via skCrypt (never stored in plaintext)
    const std::string appName    = skCrypt("YOUR_APP_NAME").decrypt();
    const std::string ownerId    = skCrypt("YOUR_OWNER_ID").decrypt();
    const std::string appSecret  = skCrypt("YOUR_APP_SECRET").decrypt();
    const std::string appVersion = skCrypt("1.0").decrypt();
    const std::string authUrl    = skCrypt("https://auth.armora.online").decrypt();

    Armora::api ArmoraApp(appName, ownerId, appSecret, appVersion, authUrl);

    std::cout << OBF("[*] Initializing Armora Auth...\n");
    ArmoraApp.init();
    if (!ArmoraApp.response.success) {
        std::cerr << OBF("[-] Init failed: ") << ArmoraApp.response.message << "\n";
        return 1;
    }
    std::cout << OBF("[+] Initialized: ") << ArmoraApp.app_data.displayName
              << " (v" << ArmoraApp.app_data.version << ")\n";

    if (ArmoraApp.check_for_update()) {
        std::cout << OBF("[!] Update available: ") << ArmoraApp.app_data.downloadLink << "\n";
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
        std::cerr << OBF("[-] Invalid option.\n");
        return 1;
    }

    if (!ArmoraApp.response.success) {
        std::cerr << OBF("[-] Auth failed: ") << ArmoraApp.response.message << "\n";
        return 1;
    }

    // 3. Seal HWID-bound session & bind server heartbeat callback
    HardenedAuth::SealSession(ArmoraApp.user_data.username);
    HardenedAuth::SetHeartbeatCallback([&]() {
        ArmoraApp.check();
        return ArmoraApp.response.success;
    });

    if (!HardenedAuth::ValidateFeatureAccess(ArmoraApp.response.success)) {
        std::cerr << OBF("[-] Session validation failed.\n");
        return 1;
    }

    std::cout << OBF("\n[+] Authenticated & Session Sealed!\n")
              << "    Username : " << ArmoraApp.user_data.username << "\n"
              << "    HWID     : " << ArmoraApp.user_data.hwid << "\n"
              << "    IP       : " << ArmoraApp.user_data.ip << "\n";

    for (const auto& sub : ArmoraApp.user_data.subscriptions) {
        std::cout << "    Sub      : " << sub.name << " (Expires: " << sub.expiry << ")\n";
    }

    ArmoraApp.start_watchdog();

    std::cout << "\n[*] Session active. Press Enter to logout and exit...\n";
    std::cin.ignore();
    std::cin.get();

    HardenedAuth::InvalidateSession();
    ArmoraApp.logout();
    return 0;
}
