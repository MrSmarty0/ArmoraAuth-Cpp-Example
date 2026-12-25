<div align="center">

# ArmoraAuth C++20 Example

**Official header-only C++20 WinHTTP client & Visual Studio / CMake starter project for `Armora::api` (`https://auth.armora.online`).**

[![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?style=flat-square&logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6?style=flat-square&logo=windows&logoColor=white)](https://github.com/MrSmarty0/ArmoraAuth-Cpp-Example)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f?style=flat-square)](LICENSE)

</div>

---

## Overview

`ArmoraAuth` is a lightweight, header-only C++20 client built on `winhttp.lib` and `nlohmann::json` (`json.hpp`). This repository provides a clean, ready-to-build **Visual Studio 2022 (`.sln` / `.vcxproj`)** and **CMake** example showing how to initialize an application, authenticate users via **Username/Password** or **License Key**, inspect subscriptions, check updates, and run the session watchdog.

---

## Project Structure

```text
ArmoraAuth-Cpp-Example/
├── ArmoraAuthExample.sln               # Visual Studio 2022 solution (x64)
├── CMakeLists.txt                      # CMake 3.20+ build configuration
├── LICENSE                             # MIT License
├── README.md                           # Documentation & API guide
├── ArmoraAuthExample/
│   ├── ArmoraAuthExample.vcxproj       # MSBuild project (C++20, WinHTTP libs)
│   ├── ArmoraAuthExample.vcxproj.filters
│   └── main.cpp                        # Complete login / license / HardenedAuth + OBF example
└── include/
    ├── ArmoraAuth/
    │   ├── auth.hpp                    # Armora::api WinHTTP client
    │   └── json.hpp                    # nlohmann::json single-header parser
    ├── Obf/
    │   ├── obfusheader.h               # OBF() compile-time obfuscation macros
    │   └── skStr.h                     # skCrypt() compile-time string encryption
    └── Protection/
        └── HardenedAuth.hpp            # HWID-sealed session, .text SHA-256 & anti-debug watchdog
```

---

## Quick Start

### 1. Configure Credentials

Open `ArmoraAuthExample/main.cpp` and replace the encrypted placeholder strings with your Armora Auth dashboard values:

```cpp
const std::string appName    = skCrypt("YOUR_APP_NAME").decrypt();
const std::string ownerId    = skCrypt("YOUR_OWNER_ID").decrypt();
const std::string appSecret  = skCrypt("YOUR_APP_SECRET").decrypt();
const std::string appVersion = skCrypt("1.0").decrypt();
const std::string authUrl    = skCrypt("https://auth.armora.online").decrypt();
```

### 2. Build with Visual Studio 2022

1. Open `ArmoraAuthExample.sln`.
2. Select **Release | x64** (or **Debug | x64**).
3. Press `Ctrl + Shift + B` to build `ArmoraAuthExample.exe`.

### 3. Build with CMake

```powershell
cmake -B build -A x64
cmake --build build --config Release
.\build\Release\ArmoraAuthExample.exe
```

---

## API Usage Cheatsheet

```cpp
#include <ArmoraAuth/auth.hpp>

Armora::api app("MyApp", "OwnerID", "AppSecret", "1.0", "https://auth.armora.online");

// 1. Initialize app session
app.init();
if (!app.response.success) {
    // Handle error: app.response.message
}

// 2. Authenticate (choose one)
app.login("username", "password");
// or:
app.license("LICENSE-KEY-HERE");

// 3. Seal HWID-bound session & bind HardenedAuth heartbeat
if (app.response.success) {
    HardenedAuth::SealSession(app.user_data.username);
    HardenedAuth::SetHeartbeatCallback([&]() { app.check(); return app.response.success; });
    HardenedAuth::StartHardenedWatchdog();
    // Hot-path check: HardenedAuth::ValidateFeatureAccess(app.response.success)
}

// 4. Clean logout on exit
HardenedAuth::InvalidateSession();
app.logout();
```

---

## License

MIT — see [LICENSE](LICENSE).
