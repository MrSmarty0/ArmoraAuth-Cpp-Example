#pragma once
/*
 * Armora Auth — C++ EXE client
 * POST /api/v1/init | /api/v1/login | /api/v1/license | /api/v1/session
 *
 *   #include <ArmoraAuth/auth.hpp>
 *   using namespace Armora;
 *   api ArmoraApp(name, ownerid, secret, version, url);
 *   ArmoraApp.init();
 *   ArmoraApp.login("user", "pass");
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#include <winhttp.h>
#include <sddl.h>
#include <ShlObj.h>
#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <cstdio>
#include <functional>

#include "json.hpp"

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")

namespace Armora {

struct channel_struct {
	std::string author;
	std::string message;
	std::string timestamp;
};

class api {
public:
	std::string name, ownerid, secret, version, url, path;
	static bool debug;

	class subscriptions_class {
	public:
		std::string name;
		std::string expiry;
	};

	class userdata {
	public:
		std::string username;
		std::string ip;
		std::string hwid;
		std::string createdate;
		std::string lastlogin;
		std::vector<subscriptions_class> subscriptions;
	};

	class appdata {
	public:
		std::string numUsers;
		std::string numOnlineUsers;
		std::string numKeys;
		std::string version;
		std::string requiredVersion;
		std::string customerPanelLink;
		std::string downloadLink;
		std::string exeName;
		std::string displayName;
		std::string standing;
		bool versionMatch = true;
		bool updateAvailable = false;
	};

	class devdata {
	public:
		std::string name;
		std::string role;
		std::string username;
		std::string bio;
		std::string portfolioUrl;
		std::string instagramUrl;
		std::string discordUrl;
		std::string banner;
		std::string image;
		std::string authorCreditLabel;
		std::string rpcClientId;
		std::string rpcLargeImageKey;
		std::string rpcSmallImageKey;
		std::string rpcSmallImageText;
		std::string rpcButton1Label;
		std::string rpcButton2Label;
		std::string espTitle;
		std::string windowTitle;
	};

	class responsedata {
	public:
		std::vector<channel_struct> channeldata;
		bool success = false;
		std::string message;
		bool isPaid = false;
		bool killed = false;
	};

	class Tfa {
	public:
		std::string secret;
		std::string link;
		Tfa& handleInput(api& /*apiInstance*/) { return *this; }
	private:
		void QrCode() {}
	};

	userdata user_data;
	appdata app_data;
	devdata dev_data;
	responsedata response;
	Tfa tfa;

	std::string sessionToken;
	std::string sessionId;
	std::string applicationId;
	bool tokenValidation = false;
	bool authenticated = false;
	bool activate = false;

	api(std::string name_,
		std::string ownerid_,
		std::string secret_,
		std::string version_,
		std::string url_ = "https://auth.armora.online",
		std::string path_ = "",
		bool debugParameter = false)
		: name(std::move(name_)),
		  ownerid(std::move(ownerid_)),
		  secret(std::move(secret_)),
		  version(std::move(version_)),
		  url(trim_slash(std::move(url_))),
		  path(std::move(path_))
	{
		debug = debugParameter;
	}

	void init() {
		response = responsedata{};

		nlohmann::json body;
		body["ownerId"] = ownerid;
		body["name"] = name;
		body["secret"] = secret;
		body["version"] = version;

		std::string raw;
		(void)get_hwid(); // pre-warm HWID cache during init
		for (int attempt = 0; attempt < 3; ++attempt) {
			raw = post_json("/api/v1/init", body, 15000);
			if (!raw.empty()) break;
			Sleep(attempt == 0 ? 150 : 350);
		}
		if (raw.empty()) {
			fail("Init request failed");
			return;
		}

		nlohmann::json j;
		try {
			j = nlohmann::json::parse(raw);
		} catch (...) {
			fail("Invalid init response");
			return;
		}

		response.success = j.value("success", false);
		response.message = j.value(
			"message",
			response.success ? std::string("Initialized") : std::string("Init failed"));

		if (!response.success) return;

		if (j.contains("application") && j.at("application").is_object()) {
			const nlohmann::json& a = j.at("application");
			app_data.version = json_str(a, "version", version);
			app_data.requiredVersion = json_str(a, "requiredVersion", app_data.version);
			app_data.standing = json_str(a, "standing", std::string("Good"));
			app_data.exeName = json_str(a, "exeName", app_data.exeName);
			app_data.displayName = json_str(a, "displayName", app_data.displayName);
			app_data.downloadLink = json_str(a, "downloadUrl", std::string());
			applicationId = json_str(a, "id", std::string());

			app_data.versionMatch = true;
			if (a.contains("versionMatch") && a.at("versionMatch").is_boolean())
				app_data.versionMatch = a.at("versionMatch").get<bool>();
			else
				app_data.versionMatch = (app_data.version == version);

			app_data.updateAvailable = false;
			if (a.contains("updateAvailable") && a.at("updateAvailable").is_boolean())
				app_data.updateAvailable = a.at("updateAvailable").get<bool>();
			else
				app_data.updateAvailable = !app_data.versionMatch && !app_data.downloadLink.empty();

			if (!app_data.versionMatch) {
				response.message = "Update available: v" + app_data.requiredVersion;
				// Keep success=true so the loader can prompt; login/license still enforce version.
			}
		}

		// Do not apply owner/seller developer branding on init — login/license sets it.
		initialized = true;
	}

	/** App name for update UI (e.g. "External Update") — not owner/seller branding. */
	std::string update_title_name() const {
		if (!name.empty()) return name;
		return "Update";
	}

	std::wstring update_title_name_w() const {
		return to_wide(update_title_name());
	}

	void license(std::string key, std::string /*code*/ = "") {
		response = responsedata{};
		if (!initialized) {
			init();
			if (!initialized) {
				if (response.message.empty()) fail("Call init() first");
				return;
			}
			response = responsedata{};
		}

		nlohmann::json body;
		body["ownerId"] = ownerid;
		body["name"] = name;
		body["secret"] = secret;
		body["key"] = key;
		body["version"] = version;
		body["hwid"] = get_hwid();

		const std::string raw = post_json("/api/v1/license", body);
		if (raw.empty()) {
			fail("License request failed");
			return;
		}

		nlohmann::json j;
		try {
			j = nlohmann::json::parse(raw);
		} catch (...) {
			fail("Invalid license response");
			return;
		}

		response.success = j.value("success", false);
		response.message = j.value(
			"message",
			response.success ? std::string("License accepted") : std::string("License failed"));

		if (!response.success) return;

		{
			std::lock_guard<std::mutex> lock(*state_mtx_);
			sessionToken = j.value("sessionToken", std::string());
			sessionId = j.value("sessionId", std::string());
			tokenValidation = j.value("tokenValidation", false);

			if (j.contains("license") && j.at("license").is_object()) {
				const nlohmann::json& lic = j.at("license");
				user_data.username = json_str(lic, "key", key);
				user_data.hwid = json_str(lic, "hwid", get_hwid());
				user_data.subscriptions.clear();
				subscriptions_class sub;
				sub.name = "default";
				sub.expiry = expiry_to_epoch(lic);
				user_data.subscriptions.push_back(sub);
			}

			clear_brand();
			apply_application(j);
			apply_developer(j);
			authenticated = true;
		}
		if (!sessionToken.empty()) start_watchdog();
	}

	/** Username + password only — server resolves which seller DB owns the account. */
	void login(std::string username, std::string password, std::string /*code*/ = "") {
		response = responsedata{};
		if (!initialized) {
			init();
			if (!initialized) {
				if (response.message.empty()) fail("Call init() first");
				return;
			}
			response = responsedata{};
		}

		nlohmann::json body;
		body["ownerId"] = ownerid;
		body["name"] = name;
		body["secret"] = secret;
		body["username"] = username;
		body["password"] = password;
		body["version"] = version;
		body["hwid"] = get_hwid();

		const std::string raw = post_json("/api/v1/login", body);
		if (raw.empty()) {
			fail("Login request failed");
			return;
		}

		nlohmann::json j;
		try {
			j = nlohmann::json::parse(raw);
		} catch (...) {
			fail("Invalid login response");
			return;
		}

		response.success = j.value("success", false);
		response.message = j.value(
			"message",
			response.success ? std::string("Login successful") : std::string("Login failed"));

		if (!response.success) return;

		{
			std::lock_guard<std::mutex> lock(*state_mtx_);
			sessionToken = j.value("sessionToken", std::string());
			sessionId = j.value("sessionId", std::string());
			tokenValidation = j.value("tokenValidation", false);

			if (j.contains("user") && j.at("user").is_object()) {
				const nlohmann::json& u = j.at("user");
				user_data.username = json_str(u, "username", username);
				user_data.hwid = json_str(u, "hwid", get_hwid());
				user_data.createdate = json_str(u, "createdAt", std::string());
				user_data.lastlogin = json_str(u, "lastLoginAt", std::string());
				user_data.subscriptions.clear();
				subscriptions_class sub;
				sub.name = "default";
				sub.expiry = expiry_to_epoch(u);
				user_data.subscriptions.push_back(sub);
			}

			clear_brand();
			apply_application(j);
			apply_developer(j);
			authenticated = true;
		}
		if (!sessionToken.empty()) start_watchdog();
	}

	/**
	 * Long-poll session watch against /api/v1/session/watch.
	 * Returns: 1 = killed/invalid (must exit), 0 = alive, 2 = not logged in, -1 = transient error.
	 */
	int watch_session(int waitMs = 15000) {
		std::string tok;
		std::string ver;
		bool isAuth = false;
		{
			std::lock_guard<std::mutex> lock(*state_mtx_);
			tok = sessionToken;
			ver = version;
			isAuth = authenticated;
		}
		if (!isAuth || tok.empty()) return 2;

		nlohmann::json body;
		body["sessionToken"] = tok;
		body["hwid"] = get_hwid();
		body["version"] = ver;
		body["waitMs"] = waitMs;

		const std::string raw = post_json("/api/v1/session/watch", body, waitMs + 10000);
		if (raw.empty()) return -1;

		nlohmann::json j;
		try {
			j = nlohmann::json::parse(raw);
		} catch (...) {
			return -1;
		}

		const bool ok = j.value("success", false);
		const bool killed = j.value("killed", !ok);
		if (!ok || killed) {
			std::lock_guard<std::mutex> lock(*state_mtx_);
			if (sessionToken == tok) {
				authenticated = false;
				sessionToken.clear();
				response.success = false;
				response.killed = true;
				response.message = json_str(j, "message", "Session terminated");
			}
			return 1;
		}
		return 0;
	}

	/** Starts idempotent background long-poll thread; calls ExitProcess(0) immediately on kill. */
	void start_watchdog() {
		if (watchdog_started_->exchange(true)) return;
		HANDLE h = CreateThread(
			nullptr,
			0,
			[](LPVOID param) -> DWORD {
				api* self = static_cast<api*>(param);
				auto alive = self->watchdog_alive_;
				for (;;) {
					if (!alive || !alive->load()) break;
					const int st = self->watch_session(15000);
					if (st == 1) {
						ExitProcess(0);
					}
					if (st == 2) {
						Sleep(150);
					} else if (st < 0) {
						Sleep(1500);
					} else {
						Sleep(50);
					}
				}
				return 0;
			},
			this,
			0,
			nullptr);
		if (h) CloseHandle(h);
		else watchdog_started_->store(false);
	}

	/** Heartbeat — dashboard kill → killed=true, success=false. */
	void check(bool /*check_paid*/ = false) {
		std::string tok;
		std::string ver;
		{
			std::lock_guard<std::mutex> lock(*state_mtx_);
			tok = sessionToken;
			ver = version;
			response = responsedata{};
			response.killed = false;
			if (tok.empty()) {
				response.success = initialized;
				response.message = initialized ? "Initialized" : "Not initialized";
				return;
			}
		}

		nlohmann::json body;
		body["sessionToken"] = tok;
		body["hwid"] = get_hwid();
		body["version"] = ver;

		const std::string raw = post_json("/api/v1/session", body);
		if (raw.empty()) {
			std::lock_guard<std::mutex> lock(*state_mtx_);
			fail("Session check failed");
			response.killed = true;
			return;
		}

		nlohmann::json j;
		try {
			j = nlohmann::json::parse(raw);
		} catch (...) {
			std::lock_guard<std::mutex> lock(*state_mtx_);
			fail("Invalid session response");
			response.killed = true;
			return;
		}

		const bool ok = j.value("success", false);
		const bool killed = j.value("killed", !ok);
		const std::string msg = json_str(
			j,
			"message",
			ok ? std::string("Session valid") : std::string("Session invalid"));

		std::lock_guard<std::mutex> lock(*state_mtx_);
		response.success = ok;
		response.killed = killed;
		response.message = msg;
		if (!ok || killed) {
			authenticated = false;
			if (killed && sessionToken == tok) sessionToken.clear();
		}
	}

	using ProgressCb = std::function<bool(size_t got, size_t total)>; // return false to cancel

	std::vector<unsigned char> fetch_bytes(
		const std::string& rawUrl,
		DWORD* outStatus = nullptr,
		const ProgressCb& onProgress = {}) const {
		std::vector<unsigned char> out;
		if (outStatus) *outStatus = 0;
		if (rawUrl.empty()) return out;

		std::string full = rawUrl;
		if (full.rfind("http://", 0) != 0 && full.rfind("https://", 0) != 0) {
			if (full.front() != '/') full = "/" + full;
			full = url + full;
		}

		bool https = false;
		std::wstring host;
		std::wstring path_w;
		INTERNET_PORT port = 0;
		if (!parse_url(full, https, host, port, path_w)) return out;

		const DWORD flags = https ? WINHTTP_FLAG_SECURE : 0;

		for (int attempt = 0; attempt < 2; ++attempt) {
			const bool useProxy = (attempt == 1);
			HINTERNET hConnect = http_pool_->acquire_connect(useProxy, host, port);
			if (!hConnect) continue;

			HINTERNET hRequest = WinHttpOpenRequest(
				hConnect,
				L"GET",
				path_w.c_str(),
				nullptr,
				WINHTTP_NO_REFERER,
				WINHTTP_DEFAULT_ACCEPT_TYPES,
				flags);
			if (!hRequest) {
				http_pool_->drop_connect(useProxy, host, port);
				continue;
			}

			WinHttpSetTimeouts(hRequest, 5000, 7000, 30000, 300000);

			BOOL ok = WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
			if (ok) ok = WinHttpReceiveResponse(hRequest, nullptr);
			if (ok) {
				DWORD status = 0;
				DWORD statusSize = sizeof(status);
				WinHttpQueryHeaders(
					hRequest,
					WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
					WINHTTP_HEADER_NAME_BY_INDEX,
					&status,
					&statusSize,
					WINHTTP_NO_HEADER_INDEX);
				if (outStatus) *outStatus = status;
				if (status >= 200 && status < 300) {
					const size_t total = query_content_length(hRequest);
					if (!read_response_body(hRequest, out, total, onProgress))
						out.clear();
				}
			} else {
				http_pool_->drop_connect(useProxy, host, port);
			}

			WinHttpCloseHandle(hRequest);
			if (ok) break;
		}
		return out;
	}

	/** POST /api/v1/update with app credentials — streams hosted EXE. */
	std::vector<unsigned char> fetch_update_api(
		DWORD* outStatus = nullptr,
		const ProgressCb& onProgress = {}) const {
		nlohmann::json body;
		body["ownerId"] = ownerid;
		body["name"] = name;
		body["secret"] = secret;
		return post_binary("/api/v1/update", body, outStatus, 300000, onProgress);
	}

	void logout() {
		sessionToken.clear();
		sessionId.clear();
		authenticated = false;
		response.success = true;
		response.message = "Logged out";
	}

	void ban(std::string /*reason*/ = "") { unsupported("ban"); }
	void log(std::string /*msg*/) {}
	std::string var(std::string /*varid*/) { unsupported("var"); return ""; }
	std::string webhook(std::string, std::string, std::string = "", std::string = "") {
		unsupported("webhook");
		return "";
	}
	void setvar(std::string, std::string) { unsupported("setvar"); }
	std::string getvar(std::string) { unsupported("getvar"); return ""; }
	bool checkblack() { return false; }
	void web_login() { unsupported("web_login"); }
	void button(std::string) { unsupported("button"); }
	void upgrade(std::string, std::string) { unsupported("upgrade"); }
	std::vector<unsigned char> download(std::string fileid) {
		if (fileid.empty()) fileid = app_data.downloadLink;
		return fetch_bytes(fileid);
	}

	/** True when server version differs and a download URL was provided. */
	bool check_for_update() const {
		return app_data.updateAvailable && !app_data.downloadLink.empty();
	}

	/**
	 * Download update EXE, write beside current binary, schedule replace+relaunch, exit.
	 * Shows a Windows progress dialog while downloading.
	 * Returns false on failure (response.message set). Does not return on success.
	 */
	bool apply_update() {
		response = responsedata{};
		if (app_data.downloadLink.empty()) {
			fail("No download URL for update");
			return false;
		}

		UpdateProgressUi progress;
		const std::wstring title = update_title_name_w() + L" Update";
		progress.begin(title.c_str(), L"Downloading update…");

		auto onProgress = [&](size_t got, size_t total) -> bool {
			return progress.tick(got, total);
		};

		std::vector<unsigned char> bytes;
		DWORD httpStatus = 0;
		// Prefer credentialed API download (reliable for Armora-hosted builds).
		if (app_data.downloadLink.find("/api/v1/update") != std::string::npos) {
			bytes = fetch_update_api(&httpStatus, onProgress);
		} else {
			bytes = fetch_bytes(app_data.downloadLink, &httpStatus, onProgress);
			// If static URL failed, try API as fallback.
			if (bytes.size() < 1024 && !progress.cancelled()) {
				progress.set_line(L"Retrying download…");
				bytes = fetch_update_api(&httpStatus, onProgress);
			}
		}

		if (progress.cancelled()) {
			progress.end();
			fail("Update cancelled");
			return false;
		}

		if (bytes.size() < 64 * 1024) {
			progress.end();
			std::ostringstream msg;
			msg << "Update download failed";
			if (httpStatus) msg << " (HTTP " << httpStatus << ")";
			msg << " — got " << bytes.size() << " bytes. Re-upload EXE on the live panel.";
			fail(msg.str());
			return false;
		}
		if (!(bytes[0] == 'M' && bytes[1] == 'Z')) {
			progress.end();
			fail("Downloaded file is not a valid EXE (missing MZ). Check update URL/upload.");
			return false;
		}

		progress.set_line(L"Installing update…");
		progress.tick(bytes.size(), bytes.size());

		char modulePath[MAX_PATH] = {};
		if (!GetModuleFileNameA(nullptr, modulePath, MAX_PATH) || modulePath[0] == '\0') {
			progress.end();
			fail("Cannot resolve current EXE path");
			return false;
		}

		const std::string exePath = modulePath;
		const std::string newPath = exePath + ".new";
		const std::string oldPath = exePath + ".old";

		// Clear leftovers from a previous attempt
		DeleteFileA(newPath.c_str());
		DeleteFileA(oldPath.c_str());

		HANDLE hFile = CreateFileA(
			newPath.c_str(),
			GENERIC_WRITE,
			0,
			nullptr,
			CREATE_ALWAYS,
			FILE_ATTRIBUTE_NORMAL,
			nullptr);
		if (hFile == INVALID_HANDLE_VALUE) {
			progress.end();
			fail("Cannot write update file");
			return false;
		}

		DWORD written = 0;
		const BOOL wrote = WriteFile(
			hFile,
			bytes.data(),
			static_cast<DWORD>(bytes.size()),
			&written,
			nullptr);
		CloseHandle(hFile);
		if (!wrote || written != bytes.size()) {
			DeleteFileA(newPath.c_str());
			progress.end();
			fail("Failed writing update file");
			return false;
		}

		progress.set_line(L"Replacing old EXE…");

		// Wait for this process to exit, swap in new EXE, delete old, relaunch.
		std::ostringstream cmd;
		cmd << "cmd.exe /C ping 127.0.0.1 -n 3 >NUL & "
			<< "move /Y \"" << exePath << "\" \"" << oldPath << "\" >NUL & "
			<< "move /Y \"" << newPath << "\" \"" << exePath << "\" >NUL & "
			<< "del /F /Q \"" << oldPath << "\" >NUL 2>&1 & "
			<< "del /F /Q \"" << newPath << "\" >NUL 2>&1 & "
			<< "start \"\" \"" << exePath << "\"";

		STARTUPINFOA si = {};
		si.cb = sizeof(si);
		si.dwFlags = STARTF_USESHOWWINDOW;
		si.wShowWindow = SW_HIDE;
		PROCESS_INFORMATION pi = {};
		std::string cmdline = cmd.str();
		if (!CreateProcessA(
				nullptr,
				cmdline.data(),
				nullptr,
				nullptr,
				FALSE,
				CREATE_NO_WINDOW,
				nullptr,
				nullptr,
				&si,
				&pi)) {
			DeleteFileA(newPath.c_str());
			progress.end();
			fail("Failed to schedule updater");
			return false;
		}
		CloseHandle(pi.hThread);
		CloseHandle(pi.hProcess);

		progress.set_line(L"Launching new version…");
		progress.end();

		response.success = true;
		response.message = "Updating…";
		ExitProcess(0);
		return true;
	}
	void regstr(std::string, std::string, std::string, std::string = "") { unsupported("regstr"); }
	void chatget(std::string) { unsupported("chatget"); }
	bool chatsend(std::string, std::string) { unsupported("chatsend"); return false; }
	void changeUsername(std::string) { unsupported("changeUsername"); }
	std::string fetchonline() { unsupported("fetchonline"); return ""; }
	void fetchstats() { unsupported("fetchstats"); }
	void forgot(std::string, std::string) { unsupported("forgot"); }

	Tfa& enable2fa(std::string /*code*/ = "") {
		unsupported("enable2fa");
		return tfa;
	}
	Tfa& disable2fa(std::string /*code*/ = "") {
		unsupported("disable2fa");
		return tfa;
	}

private:
	struct WinHttpPool {
		std::mutex mtx;
		HINTERNET directSession = nullptr;
		HINTERNET proxySession = nullptr;
		struct ConnEntry {
			bool proxy = false;
			std::wstring host;
			INTERNET_PORT port = 0;
			HINTERNET conn = nullptr;
		};
		std::vector<ConnEntry> conns;

		~WinHttpPool() {
			for (auto& c : conns) {
				if (c.conn) WinHttpCloseHandle(c.conn);
			}
			if (directSession) WinHttpCloseHandle(directSession);
			if (proxySession) WinHttpCloseHandle(proxySession);
		}

		HINTERNET acquire_session_locked(bool useSystemProxy) {
			HINTERNET& target = useSystemProxy ? proxySession : directSession;
			if (!target) target = open_session(useSystemProxy);
			return target;
		}

		HINTERNET acquire_connect(bool useSystemProxy, const std::wstring& host, INTERNET_PORT port) {
			std::lock_guard<std::mutex> lock(mtx);
			for (const auto& c : conns) {
				if (c.proxy == useSystemProxy && c.port == port && c.host == host && c.conn)
					return c.conn;
			}
			HINTERNET sess = acquire_session_locked(useSystemProxy);
			if (!sess) return nullptr;
			HINTERNET conn = WinHttpConnect(sess, host.c_str(), port, 0);
			if (conn) conns.push_back({ useSystemProxy, host, port, conn });
			return conn;
		}

		void drop_connect(bool useSystemProxy, const std::wstring& host, INTERNET_PORT port) {
			std::lock_guard<std::mutex> lock(mtx);
			for (auto it = conns.begin(); it != conns.end(); ++it) {
				if (it->proxy == useSystemProxy && it->port == port && it->host == host) {
					if (it->conn) WinHttpCloseHandle(it->conn);
					conns.erase(it);
					break;
				}
			}
		}
	};

	std::string enckey;
	bool initialized = false;
	std::shared_ptr<std::mutex> state_mtx_ = std::make_shared<std::mutex>();
	std::shared_ptr<WinHttpPool> http_pool_ = std::make_shared<WinHttpPool>();
	std::shared_ptr<std::atomic<bool>> watchdog_started_ = std::make_shared<std::atomic<bool>>(false);
	std::shared_ptr<std::atomic<bool>> watchdog_alive_ = std::make_shared<std::atomic<bool>>(true);

	static std::string trim_slash(std::string u) {
		while (!u.empty() && (u.back() == '/' || u.back() == '\\'))
			u.pop_back();
		return u;
	}

	void fail(const std::string& msg) {
		response.success = false;
		response.message = msg;
	}

	void unsupported(const std::string& feature) {
		response.success = false;
		response.message = "Not supported on Armora: " + feature;
	}

	static std::string json_str(const nlohmann::json& obj, const char* key, const std::string& fallback = "") {
		if (obj.contains(key) && obj.at(key).is_string())
			return obj.at(key).get<std::string>();
		return fallback;
	}

	void clear_brand() {
		app_data.exeName.clear();
		app_data.displayName.clear();
		dev_data = {};
	}

	void apply_application(const nlohmann::json& j) {
		if (j.contains("application") && j.at("application").is_object()) {
			const nlohmann::json& a = j.at("application");
			// Prefer explicit seller brand fields; empty string clears stale owner brand.
			if (a.contains("exeName"))
				app_data.exeName = json_str(a, "exeName", std::string());
			if (a.contains("displayName"))
				app_data.displayName = json_str(a, "displayName", std::string());
			app_data.version = json_str(a, "version", app_data.version);
			app_data.requiredVersion = json_str(a, "requiredVersion", app_data.requiredVersion);
			const std::string dl = json_str(a, "downloadUrl", std::string());
			if (!dl.empty()) app_data.downloadLink = dl;
			applicationId = json_str(a, "id", applicationId);
		}
		if (j.contains("detected") && j.at("detected").is_object()) {
			const nlohmann::json& d = j.at("detected");
			if (d.contains("exeName"))
				app_data.exeName = json_str(d, "exeName", std::string());
		}
	}

	void apply_developer(const nlohmann::json& j) {
		if (!j.contains("developer") || !j.at("developer").is_object())
			return;
		const nlohmann::json& d = j.at("developer");
		// Replace (no merge with previous owner/seller) so shop switches stick.
		dev_data.name = json_str(d, "name", std::string());
		dev_data.role = json_str(d, "role", std::string());
		dev_data.username = json_str(d, "username", std::string());
		dev_data.bio = json_str(d, "bio", std::string());
		dev_data.portfolioUrl = json_str(d, "portfolioUrl", std::string());
		dev_data.instagramUrl = json_str(d, "instagramUrl", std::string());
		dev_data.discordUrl = json_str(d, "discordUrl", std::string());
		dev_data.banner = json_str(d, "banner", std::string());
		dev_data.image = json_str(d, "image", std::string());
		dev_data.authorCreditLabel = json_str(d, "authorCreditLabel", std::string());
		dev_data.rpcClientId = json_str(d, "rpcClientId", std::string());
		dev_data.rpcLargeImageKey = json_str(d, "rpcLargeImageKey", std::string());
		dev_data.rpcSmallImageKey = json_str(d, "rpcSmallImageKey", std::string());
		dev_data.rpcSmallImageText = json_str(d, "rpcSmallImageText", std::string());
		dev_data.rpcButton1Label = json_str(d, "rpcButton1Label", std::string());
		dev_data.rpcButton2Label = json_str(d, "rpcButton2Label", std::string());
		dev_data.espTitle = json_str(d, "espTitle", std::string());
		dev_data.windowTitle = json_str(d, "windowTitle", std::string());
	}

	static std::string expiry_to_epoch(const nlohmann::json& obj) {
		if (!obj.contains("expiresAt") || obj.at("expiresAt").is_null())
			return "lifetime";

		std::string iso;
		try {
			iso = obj.at("expiresAt").is_string()
				? obj.at("expiresAt").get<std::string>()
				: obj.at("expiresAt").dump();
		} catch (...) {
			return "lifetime";
		}

		bool digits = !iso.empty();
		for (char c : iso) {
			if (c < '0' || c > '9') { digits = false; break; }
		}
		if (digits) return iso;

		int Y = 0, M = 0, D = 0, h = 0, m = 0, s = 0;
		if (sscanf_s(iso.c_str(), "%d-%d-%dT%d:%d:%d", &Y, &M, &D, &h, &m, &s) >= 3) {
			SYSTEMTIME st = {};
			st.wYear = (WORD)Y;
			st.wMonth = (WORD)M;
			st.wDay = (WORD)D;
			st.wHour = (WORD)h;
			st.wMinute = (WORD)m;
			st.wSecond = (WORD)s;
			FILETIME ft = {};
			if (SystemTimeToFileTime(&st, &ft)) {
				ULARGE_INTEGER uli;
				uli.LowPart = ft.dwLowDateTime;
				uli.HighPart = ft.dwHighDateTime;
				const ULONGLONG EPOCH_DIFF = 116444736000000000ULL;
				const time_t epoch = (time_t)((uli.QuadPart - EPOCH_DIFF) / 10000000ULL);
				return std::to_string((long long)epoch);
			}
		}
		return iso;
	}

	static std::string get_hwid() {
		static std::mutex hwidMtx;
		static std::string cached;
		std::lock_guard<std::mutex> lock(hwidMtx);
		if (!cached.empty()) return cached;

		HANDLE token = nullptr;
		if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
			DWORD needed = 0;
			GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
			if (needed > 0) {
				std::vector<BYTE> buf(needed);
				if (GetTokenInformation(token, TokenUser, buf.data(), needed, &needed)) {
					TOKEN_USER* user = reinterpret_cast<TOKEN_USER*>(buf.data());
					LPSTR sidStr = nullptr;
					if (ConvertSidToStringSidA(user->User.Sid, &sidStr) && sidStr) {
						cached = sidStr;
						LocalFree(sidStr);
						CloseHandle(token);
						return cached;
					}
				}
			}
			CloseHandle(token);
		}

		DWORD serial = 0;
		GetVolumeInformationA("C:\\", nullptr, 0, &serial, nullptr, nullptr, nullptr, 0);
		char computer[MAX_COMPUTERNAME_LENGTH + 1] = {};
		DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
		GetComputerNameA(computer, &size);

		std::ostringstream oss;
		oss << computer << "-" << std::hex << std::uppercase << serial;
		cached = oss.str();
		return cached;
	}

	static std::wstring to_wide(const std::string& s) {
		if (s.empty()) return L"";
		int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
		std::wstring out(static_cast<size_t>(n), L'\0');
		MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &out[0], n);
		return out;
	}

	static bool parse_url(const std::string& full, bool& https, std::wstring& host, INTERNET_PORT& port, std::wstring& path_out) {
		https = false;
		std::string rest = full;
		if (rest.rfind("https://", 0) == 0) {
			https = true;
			rest = rest.substr(8);
		} else if (rest.rfind("http://", 0) == 0) {
			rest = rest.substr(7);
		} else {
			return false;
		}

		std::string host_port = rest;
		std::string path_part = "/";
		const size_t slash = rest.find('/');
		if (slash != std::string::npos) {
			host_port = rest.substr(0, slash);
			path_part = rest.substr(slash);
		}

		port = https ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT;
		const size_t colon = host_port.find(':');
		std::string host_a = host_port;
		if (colon != std::string::npos) {
			host_a = host_port.substr(0, colon);
			port = static_cast<INTERNET_PORT>(std::stoi(host_port.substr(colon + 1)));
		}

		host = to_wide(host_a);
		path_out = to_wide(path_part);
		return !host.empty();
	}

	class UpdateProgressUi {
	public:
		void begin(const wchar_t* title, const wchar_t* line) {
			CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
			if (FAILED(CoCreateInstance(
					CLSID_ProgressDialog,
					nullptr,
					CLSCTX_INPROC_SERVER,
					IID_IProgressDialog,
					reinterpret_cast<void**>(&dlg_)))) {
				dlg_ = nullptr;
				return;
			}
			dlg_->SetTitle(title);
			dlg_->SetLine(1, line, FALSE, nullptr);
			dlg_->SetLine(2, L"Please wait…", FALSE, nullptr);
			dlg_->StartProgressDialog(
				nullptr,
				nullptr,
				PROGDLG_MODAL | PROGDLG_AUTOTIME | PROGDLG_NOMINIMIZE,
				nullptr);
		}

		void set_line(const wchar_t* line) {
			if (dlg_) dlg_->SetLine(1, line, FALSE, nullptr);
		}

		bool tick(size_t got, size_t total) {
			if (!dlg_) return true;
			if (dlg_->HasUserCancelled()) {
				cancelled_ = true;
				return false;
			}
			if (total > 0) {
				dlg_->SetProgress64(got, total);
				const int pct = static_cast<int>((got * 100) / total);
				wchar_t line2[96] = {};
				swprintf_s(line2, L"%d%%  (%zu / %zu KB)", pct, got / 1024, total / 1024);
				dlg_->SetLine(2, line2, FALSE, nullptr);
			} else {
				wchar_t line2[96] = {};
				swprintf_s(line2, L"Downloaded %zu KB…", got / 1024);
				dlg_->SetLine(2, line2, FALSE, nullptr);
			}
			return true;
		}

		bool cancelled() const { return cancelled_; }

		void end() {
			if (dlg_) {
				dlg_->StopProgressDialog();
				dlg_->Release();
				dlg_ = nullptr;
			}
		}

		~UpdateProgressUi() { end(); }

	private:
		IProgressDialog* dlg_ = nullptr;
		bool cancelled_ = false;
	};

	static size_t query_content_length(HINTERNET hRequest) {
		wchar_t buf[64] = {};
		DWORD sz = sizeof(buf);
		if (!WinHttpQueryHeaders(
				hRequest,
				WINHTTP_QUERY_CONTENT_LENGTH,
				WINHTTP_HEADER_NAME_BY_INDEX,
				buf,
				&sz,
				WINHTTP_NO_HEADER_INDEX)) {
			return 0;
		}
		return static_cast<size_t>(_wtoi64(buf));
	}

	static bool read_response_body(
		HINTERNET hRequest,
		std::vector<unsigned char>& out,
		size_t total,
		const ProgressCb& onProgress) {
		out.clear();
		if (onProgress && !onProgress(0, total)) return false;
		for (;;) {
			DWORD avail = 0;
			if (!WinHttpQueryDataAvailable(hRequest, &avail) || avail == 0)
				break;
			const size_t offset = out.size();
			out.resize(offset + avail);
			DWORD read = 0;
			if (!WinHttpReadData(hRequest, out.data() + offset, avail, &read) || read == 0) {
				out.resize(offset);
				break;
			}
			out.resize(offset + read);
			if (onProgress && !onProgress(out.size(), total ? total : out.size())) {
				out.clear();
				return false;
			}
		}
		return true;
	}

	std::string post_json(const std::string& endpoint, const nlohmann::json& body, int receiveTimeoutMs = 30000) {
		DWORD status = 0;
		const auto bytes = post_binary(endpoint, body, &status, receiveTimeoutMs);
		return std::string(bytes.begin(), bytes.end());
	}

	static HINTERNET open_session(bool useSystemProxy) {
		HINTERNET hSession = WinHttpOpen(
			L"ArmoraAuth/1.0",
			useSystemProxy ? WINHTTP_ACCESS_TYPE_DEFAULT_PROXY : WINHTTP_ACCESS_TYPE_NO_PROXY,
			WINHTTP_NO_PROXY_NAME,
			WINHTTP_NO_PROXY_BYPASS,
			0);
		if (!hSession) return nullptr;

		DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#ifdef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
		protocols |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
#endif
		if (!WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols))) {
			DWORD tls12 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
			WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &tls12, sizeof(tls12));
		}
		DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
		WinHttpSetOption(hSession, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy));
		return hSession;
	}

	std::vector<unsigned char> post_binary(
		const std::string& endpoint,
		const nlohmann::json& body,
		DWORD* outStatus = nullptr,
		int receiveTimeoutMs = 300000,
		const ProgressCb& onProgress = {}) const {
		std::vector<unsigned char> result;
		if (outStatus) *outStatus = 0;

		const std::string full = url + endpoint;
		bool https = false;
		std::wstring host;
		std::wstring path_w;
		INTERNET_PORT port = 0;
		if (!parse_url(full, https, host, port, path_w)) {
			if (debug) OutputDebugStringA("Armora: bad url\n");
			return result;
		}

		const std::string payload = body.dump();
		const DWORD flags = https ? WINHTTP_FLAG_SECURE : 0;

		// Fast direct keep-alive connection first (avoids WPAD stall + TLS re-handshake), proxy fallback on failure.
		for (int attempt = 0; attempt < 2; ++attempt) {
			const bool useProxy = (attempt == 1);
			HINTERNET hConnect = http_pool_->acquire_connect(useProxy, host, port);
			if (!hConnect) continue;

			HINTERNET hRequest = WinHttpOpenRequest(
				hConnect,
				L"POST",
				path_w.c_str(),
				nullptr,
				WINHTTP_NO_REFERER,
				WINHTTP_DEFAULT_ACCEPT_TYPES,
				flags);
			if (!hRequest) {
				http_pool_->drop_connect(useProxy, host, port);
				continue;
			}

			WinHttpSetTimeouts(hRequest, 5000, 7000, 30000, receiveTimeoutMs);

			BOOL ok = WinHttpSendRequest(
				hRequest,
				L"Content-Type: application/json\r\n",
				static_cast<DWORD>(-1),
				(LPVOID)payload.data(),
				static_cast<DWORD>(payload.size()),
				static_cast<DWORD>(payload.size()),
				0);

			if (ok) ok = WinHttpReceiveResponse(hRequest, nullptr);
			if (ok) {
				DWORD status = 0;
				DWORD statusSize = sizeof(status);
				WinHttpQueryHeaders(
					hRequest,
					WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
					WINHTTP_HEADER_NAME_BY_INDEX,
					&status,
					&statusSize,
					WINHTTP_NO_HEADER_INDEX);
				if (outStatus) *outStatus = status;
				const size_t total = query_content_length(hRequest);
				if (!read_response_body(hRequest, result, total, onProgress))
					result.clear();
			} else {
				http_pool_->drop_connect(useProxy, host, port);
			}

			WinHttpCloseHandle(hRequest);

			if (!result.empty()) break;
		}

		if (debug) {
			std::ostringstream dbg;
			dbg << "Armora " << endpoint << " binary => " << result.size() << " bytes\n";
			OutputDebugStringA(dbg.str().c_str());
		}

		return result;
	}
};

inline bool api::debug = false;

} // namespace Armora
