#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <Windows.h>
#include <bcrypt.h>
#include <intrin.h>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <mutex>
#include <random>
#include <string>
#include <thread>

#pragma comment(lib, "bcrypt.lib")

namespace HardenedAuth {

// Disable pre-pack static .text SHA-256 when protecting with Themida/VMProtect (use Themida Anti-File patching instead).
inline constexpr bool kEnforceStaticTextHash = false;
inline constexpr uint8_t kStaticDigestXorKey = 0x5A;

struct TextDigestStamp {
	uint64_t magic0;
	uint64_t magic1;
	uint8_t  xoredSha256[32];
};

// Volatile prevents MSVC LTCG from folding these bytes into .text.
inline const volatile TextDigestStamp kTextDigestStamp = {
	0x41524D4F52415F53ULL,
	0x544558545F534841ULL,
	{}
};

// Non-zero bits indicate tampering/debugging detected; silently corrupts sealed auth MAC & derived keys.
inline std::atomic<uint64_t> g_AuthPoison{ 0 };
inline std::atomic<bool>     g_WatchdogStarted{ false };
inline std::atomic<bool>     g_BaselineReady{ false };
inline std::array<uint8_t, 32> g_StartupTextSha256{};
inline const uint8_t*        g_CachedTextPtr = nullptr;
inline ULONG                 g_CachedTextLen = 0;

inline std::mutex            g_HeartbeatMutex;
inline std::function<bool()> g_HeartbeatFn;

inline void AccumulatePoison(uint64_t bit) noexcept {
	g_AuthPoison.fetch_or(bit, std::memory_order_relaxed);
}

[[nodiscard]] inline uint64_t Fnv1a64(const void* data, size_t len, uint64_t seed = 0xcbf29ce484222325ULL) noexcept {
	const auto* bytes = static_cast<const uint8_t*>(data);
	uint64_t h = seed;
	for (size_t i = 0; i < len; ++i) {
		h ^= bytes[i];
		h *= 0x100000001b3ULL;
	}
	return h;
}

// Machine-bound hardware fingerprint (CPUID + system volume serial).
[[nodiscard]] inline uint64_t ComputeHwidHash() noexcept {
	static std::atomic<uint64_t> cached{ 0 };
	uint64_t h = cached.load(std::memory_order_acquire);
	if (h != 0) return h;

	int cpuInfo[4]{};
	__cpuid(cpuInfo, 0);
	uint64_t acc = Fnv1a64(cpuInfo, sizeof(cpuInfo));

	__cpuid(cpuInfo, 1);
	acc = Fnv1a64(cpuInfo, sizeof(cpuInfo), acc);

	wchar_t sysDir[MAX_PATH]{};
	if (GetSystemDirectoryW(sysDir, MAX_PATH) >= 3) {
		wchar_t root[4] = { sysDir[0], L':', L'\\', L'\0' };
		DWORD serial = 0;
		if (GetVolumeInformationW(root, nullptr, 0, &serial, nullptr, nullptr, nullptr, 0)) {
			acc = Fnv1a64(&serial, sizeof(serial), acc);
		}
	}

	if (acc == 0) acc = 0x9e3779b97f4a7c15ULL;
	cached.store(acc, std::memory_order_release);
	return acc;
}

[[nodiscard]] inline uint64_t CurrentEpochSec() noexcept {
	using namespace std::chrono;
	return static_cast<uint64_t>(duration_cast<seconds>(system_clock::now().time_since_epoch()).count());
}

// Hides the calling thread from usermode debuggers via ThreadHideFromDebugger (0x11).
inline void HideCurrentThreadFromDebugger() noexcept {
#ifdef _DEBUG
	return;
#else
	using FnNtSIT = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG);
	static const auto pNtSIT = reinterpret_cast<FnNtSIT>(
		GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationThread"));
	if (pNtSIT) {
		pNtSIT(GetCurrentThread(), 0x11 /*ThreadHideFromDebugger*/, nullptr, 0);
	}
#endif
}

// Caches .text range on first call so PE header erasure does not break ongoing integrity checks.
inline bool CacheTextRangeIfNeeded() noexcept {
	if (g_CachedTextPtr && g_CachedTextLen) return true;

	HMODULE base = GetModuleHandleW(nullptr);
	if (!base) return false;

	const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
	if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

	const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(
		reinterpret_cast<const uint8_t*>(base) + dos->e_lfanew);
	if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

	const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
	for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
		if (std::memcmp(sec->Name, ".text", 5) == 0) {
			g_CachedTextPtr = reinterpret_cast<const uint8_t*>(base) + sec->VirtualAddress;
			g_CachedTextLen = sec->Misc.VirtualSize;
			return g_CachedTextLen > 0;
		}
	}
	// Fallback when packer (e.g. Themida) strips section names: use BaseOfCode / first section.
	if (nt->FileHeader.NumberOfSections > 0) {
		const IMAGE_SECTION_HEADER* first = IMAGE_FIRST_SECTION(nt);
		for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
			if (first[i].VirtualAddress == nt->OptionalHeader.BaseOfCode && first[i].Misc.VirtualSize > 0) {
				g_CachedTextPtr = reinterpret_cast<const uint8_t*>(base) + first[i].VirtualAddress;
				g_CachedTextLen = first[i].Misc.VirtualSize;
				return true;
			}
		}
		if (first[0].Misc.VirtualSize > 0) {
			g_CachedTextPtr = reinterpret_cast<const uint8_t*>(base) + first[0].VirtualAddress;
			g_CachedTextLen = first[0].Misc.VirtualSize;
			return true;
		}
	}
	return false;
}

// Computes SHA-256 of the in-memory .text section using Windows CNG.
inline bool ComputeTextSectionSha256(std::array<uint8_t, 32>& outDigest) noexcept {
	if (!CacheTextRangeIfNeeded()) return false;

	BCRYPT_ALG_HANDLE hAlg = nullptr;
	BCRYPT_HASH_HANDLE hHash = nullptr;
	if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
		return false;

	bool ok = false;
	if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
		if (BCryptHashData(hHash, const_cast<PUCHAR>(g_CachedTextPtr), g_CachedTextLen, 0) == 0 &&
			BCryptFinishHash(hHash, outDigest.data(), static_cast<ULONG>(outDigest.size()), 0) == 0) {
			ok = true;
		}
		BCryptDestroyHash(hHash);
	}
	BCryptCloseAlgorithmProvider(hAlg, 0);
	return ok;
}

inline void CaptureOrVerifyTextIntegrity() noexcept {
	std::array<uint8_t, 32> digest{};
	if (!ComputeTextSectionSha256(digest)) {
		AccumulatePoison(1ULL << 8);
		return;
	}

#ifndef _DEBUG
	if constexpr (kEnforceStaticTextHash) {
		uint8_t diff = 0;
		for (size_t i = 0; i < digest.size(); ++i) {
			const uint8_t expected = static_cast<uint8_t>(kTextDigestStamp.xoredSha256[i] ^ kStaticDigestXorKey);
			diff |= static_cast<uint8_t>(digest[i] ^ expected);
		}
		if (diff != 0) AccumulatePoison(1ULL << 9);
	}
#endif

	if (!g_BaselineReady.load(std::memory_order_acquire)) {
		g_StartupTextSha256 = digest;
		g_BaselineReady.store(true, std::memory_order_release);
		return;
	}

	// Detect live .text patches / software breakpoints (0xCC) applied after startup.
	uint8_t diff = 0;
	for (size_t i = 0; i < digest.size(); ++i) {
		diff |= static_cast<uint8_t>(digest[i] ^ g_StartupTextSha256[i]);
	}
	if (diff != 0) AccumulatePoison(1ULL << 10);
}

// Anti-dump: intentionally no-op in usermode C++ to preserve x64 .pdata exception tables & Win32 resources.
// Use VMProtect/Themida PE header protection if full header stripping is required.
inline void ErasePeHeaderInMemory() noexcept {}

// Direct PEB walk without calling IsDebuggerPresent.
inline void CheckPebFlags() noexcept {
#ifdef _DEBUG
	return;
#else
#if defined(_M_X64) || defined(__x86_64__)
	const auto* peb = reinterpret_cast<const uint8_t*>(__readgsqword(0x60));
	if (peb) {
		if (peb[0x02] != 0) AccumulatePoison(1ULL << 5); // BeingDebugged
		const uint32_t ntGlobalFlag = *reinterpret_cast<const uint32_t*>(peb + 0xBC);
		if ((ntGlobalFlag & 0x70u) != 0) AccumulatePoison(1ULL << 6); // FLG_HEAP_* debugger flags
	}
#elif defined(_M_IX86) || defined(__i386__)
	const auto* peb = reinterpret_cast<const uint8_t*>(__readfsdword(0x30));
	if (peb) {
		if (peb[0x02] != 0) AccumulatePoison(1ULL << 5);
		const uint32_t ntGlobalFlag = *reinterpret_cast<const uint32_t*>(peb + 0x68);
		if ((ntGlobalFlag & 0x70u) != 0) AccumulatePoison(1ULL << 6);
	}
#endif
#endif
}

// Detects inline JMP/INT3 hooks on critical auth and anti-debug APIs (Frida/MinHook/Detours/Fiddler).
inline void VerifyCriticalApiPrologues() noexcept {
#ifdef _DEBUG
	return;
#else
	auto isHooked = [](const wchar_t* modName, const char* fnName) -> bool {
		HMODULE mod = GetModuleHandleW(modName);
		if (!mod) return false;
		const auto* p = reinterpret_cast<const uint8_t*>(GetProcAddress(mod, fnName));
		if (!p) return false;
		if (p[0] == 0xCC || p[0] == 0xE9 || p[0] == 0xEB) return true;
		if (p[0] == 0xFF && p[1] == 0x25) return true;
		if (p[0] == 0x48 && p[1] == 0xB8 && p[10] == 0xFF && p[11] == 0xE0) return true; // mov rax, imm64; jmp rax
		return false;
	};

	if (isHooked(L"ntdll.dll", "NtQueryInformationProcess") ||
		isHooked(L"ntdll.dll", "NtSetInformationThread")) {
		AccumulatePoison(1ULL << 11);
	}
	if (isHooked(L"kernel32.dll", "IsDebuggerPresent") ||
		isHooked(L"kernel32.dll", "CheckRemoteDebuggerPresent")) {
		AccumulatePoison(1ULL << 12);
	}
#endif
}

// Detects single-stepping via RDTSC cycle delta across 3 consecutive samples.
inline void CheckRdtscTiming() noexcept {
#ifdef _DEBUG
	return;
#else
	int slowSamples = 0;
	for (int i = 0; i < 5; ++i) {
		int dummy[4]{};
		const uint64_t t0 = __rdtsc();
		__cpuid(dummy, 0);
		const uint64_t t1 = __rdtsc();
		if ((t1 - t0) > 1000000ULL) {
			++slowSamples;
		}
	}
	if (slowSamples >= 5) {
		AccumulatePoison(1ULL << 14);
	}
#endif
}

// Independent anti-debugging checks; never exits immediately.
inline void RunAntiDebugPass() noexcept {
#ifdef _DEBUG
	return;
#else
	CheckPebFlags();
	VerifyCriticalApiPrologues();
	CheckRdtscTiming();

	if (IsDebuggerPresent()) {
		AccumulatePoison(1ULL << 0);
	}

	BOOL remoteDbg = FALSE;
	if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remoteDbg) && remoteDbg) {
		AccumulatePoison(1ULL << 1);
	}

	using FnNtQIP = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
	static const auto pNtQIP = reinterpret_cast<FnNtQIP>(
		GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
	if (pNtQIP) {
		DWORD_PTR debugPort = 0;
		if (pNtQIP(GetCurrentProcess(), 7 /*ProcessDebugPort*/, &debugPort, sizeof(debugPort), nullptr) == 0 &&
			debugPort != 0) {
			AccumulatePoison(1ULL << 2);
		}

		DWORD noDebugInherit = 1;
		if (pNtQIP(GetCurrentProcess(), 31 /*ProcessDebugFlags*/, &noDebugInherit, sizeof(noDebugInherit), nullptr) == 0 &&
			noDebugInherit == 0) {
			AccumulatePoison(1ULL << 3);
		}
	}

	CONTEXT ctx{};
	ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
	if (GetThreadContext(GetCurrentThread(), &ctx) &&
		(ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0)) {
		AccumulatePoison(1ULL << 4);
	}
#endif
}

struct SealedAuthState {
	uint64_t opaqueToken[4]{};
	uint64_t sessionSalt{ 0 };
	uint64_t expiryEpochSec{ 0 };
	uint32_t capabilityMask{ 0 };
	uint32_t mac{ 0 };

	[[nodiscard]] uint32_t ComputeMac(uint64_t hwidHash, uint64_t poison) const noexcept {
		uint64_t h = 0xcbf29ce484222325ULL ^ hwidHash ^ (poison * 0x9e3779b97f4a7c15ULL);
		h = Fnv1a64(opaqueToken, sizeof(opaqueToken), h);
		h = Fnv1a64(&sessionSalt, sizeof(sessionSalt), h);
		h = Fnv1a64(&expiryEpochSec, sizeof(expiryEpochSec), h);
		h = Fnv1a64(&capabilityMask, sizeof(capabilityMask), h);
		return static_cast<uint32_t>(h ^ (h >> 32));
	}

	[[nodiscard]] bool Validate(uint64_t hwidHash, uint64_t nowEpoch) const noexcept {
		const uint64_t poison = g_AuthPoison.load(std::memory_order_relaxed);
		if (poison != 0) return false;
		if ((capabilityMask & 0x1u) == 0) return false;
		if (expiryEpochSec <= nowEpoch) return false;
		return ComputeMac(hwidHash, poison) == mac;
	}
};

inline std::mutex      g_AuthStateMutex;
inline SealedAuthState g_SealedAuth{};

inline void SetHeartbeatCallback(std::function<bool()> fn) noexcept {
	std::lock_guard<std::mutex> lock(g_HeartbeatMutex);
	g_HeartbeatFn = std::move(fn);
}

inline void SealSession(const std::string& username, uint32_t capabilityMask = 0x1u, uint64_t ttlSeconds = 86400ULL) noexcept {
	RunAntiDebugPass();
	CaptureOrVerifyTextIntegrity();

	const uint64_t hwid = ComputeHwidHash();
	const uint64_t now = CurrentEpochSec();
	const uint64_t poison = g_AuthPoison.load(std::memory_order_relaxed);

	std::random_device rd;
	uint64_t salt = (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd()) ^ GetTickCount64();

	SealedAuthState next{};
	next.sessionSalt = salt;
	next.expiryEpochSec = now + ttlSeconds;
	next.capabilityMask = capabilityMask;

	uint64_t userHash = username.empty() ? 0x517cc1b727220a95ULL : Fnv1a64(username.data(), username.size(), salt);
	for (size_t i = 0; i < 4; ++i) {
		next.opaqueToken[i] = (userHash ^ (hwid * (i + 1)) ^ (salt >> i)) ^ poison;
	}
	next.mac = next.ComputeMac(hwid, poison);

	std::lock_guard<std::mutex> lock(g_AuthStateMutex);
	g_SealedAuth = next;
}

inline void InvalidateSession() noexcept {
	std::lock_guard<std::mutex> lock(g_AuthStateMutex);
	SecureZeroMemory(&g_SealedAuth, sizeof(g_SealedAuth));
}

// Fast hot-path check for UI controls and feature handlers (ESP / Memory / Aim).
[[nodiscard]] inline bool ValidateFeatureAccess(bool externalAuthenticatedFlag = true) noexcept {
	if (!externalAuthenticatedFlag) return false;
	if (g_AuthPoison.load(std::memory_order_relaxed) != 0) return false;

	SealedAuthState snapshot{};
	{
		std::lock_guard<std::mutex> lock(g_AuthStateMutex);
		snapshot = g_SealedAuth;
	}
	return snapshot.Validate(ComputeHwidHash(), CurrentEpochSec());
}

inline void StartHardenedWatchdog() noexcept {
	if (g_WatchdogStarted.exchange(true, std::memory_order_acq_rel)) return;

	RunAntiDebugPass();
	CaptureOrVerifyTextIntegrity();
	ErasePeHeaderInMemory();

	std::thread([]() {
		HideCurrentThreadFromDebugger();
		std::mt19937 rng(static_cast<uint32_t>(GetTickCount64()));
		std::uniform_int_distribution<int> jitterMs(2500, 5500);
		uint64_t lastHeartbeatEpoch = CurrentEpochSec();

		for (;;) {
			std::this_thread::sleep_for(std::chrono::milliseconds(jitterMs(rng)));
			RunAntiDebugPass();
			CaptureOrVerifyTextIntegrity();

			// Periodic server session heartbeat (~180s) when a session is active.
			const uint64_t now = CurrentEpochSec();
			if (now - lastHeartbeatEpoch >= 180ULL) {
				lastHeartbeatEpoch = now;
				if (ValidateFeatureAccess(true)) {
					std::function<bool()> cb;
					{
						std::lock_guard<std::mutex> lock(g_HeartbeatMutex);
						cb = g_HeartbeatFn;
					}
					if (cb && !cb()) {
						AccumulatePoison(1ULL << 15);
						InvalidateSession();
					}
				}
			}
		}
	}).detach();
}

} // namespace HardenedAuth
