/*
 * Offsets.h
 *
 * C++ Roblox Offset Fetcher
 * Offset fetcher that fetches offsets from offsets.credosdev.lol
 * Credits to credoxy (+rep cuz his offsets are good)
 * (inspired by kitdoescode)
 *
 * author: _exthk
 * version: 1.1
 * license: MIT
 * 
 * copyright (c) 2026 _exthk
 *
 */
#pragma once
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
 // thread's because the offset fetcher is a little slow
#include <thread>
#include <vector>
#include <chrono>
#include <cstdint>
#include <string>
#include <iomanip>
#include <stdexcept>
#include <unordered_map>
#include <functional>
#include <atomic>
#include <sstream>
#include <regex>

#pragma comment(lib, "winhttp.lib")

// will parse offsets only

namespace Offsets {
	// globals
	inline std::uintptr_t FakeDMPointer = 0x0;
	inline std::uintptr_t FakeToRealDM = 0x0;
	inline std::uintptr_t VisualEnginePointer = 0x0;
	inline std::uintptr_t TaskSchedulerPointer = 0x0;

	namespace ScriptContext {
		inline std::uintptr_t RequireBypass = 0x0;
		inline std::uintptr_t ScriptContextToLuaState = 0x0;
		inline std::uintptr_t CoreState = 0x0; // the core lua state
	}

	namespace Bytecode {
		// Regular bytecode offsets
		inline std::uintptr_t Pointer = 0x0;
		inline std::uintptr_t Size = 0x0;
		inline std::uintptr_t Capacity = 0x0; // ngl i dont know what this does but hey it might be useful
		// local script
		inline std::uintptr_t LocalScriptByteCode = 0x0;
		// is for module script
		inline std::uintptr_t ModuleScriptByteCode = 0x0;
		inline std::uintptr_t IsRobloxScript = 0x0; // called IsCoreScript in the offsets, however Roblox themselves define the name as "IsRobloxScript"
		inline std::uintptr_t ModuleState = 0x0; // is in ExtraSpace::CoreState, wrong name?? Should be called ModuleState.
		inline std::uintptr_t ModuleFlags = 0x0; // resolved after IsRobloxScript is set, same as IsRobloxScript - 0x4
	}

	namespace DataModel {
		inline std::uintptr_t Children = 0x0; // i didnt even know this field existed ngl
		inline std::uintptr_t GameId = 0x0;
		inline std::uintptr_t LocalPlayer = 0x118;
		inline std::uintptr_t GameLoaded = 0x0;
		inline std::uintptr_t ScriptContext = 0x0; // 0x440 has never changed, for years now, but ill still have it like this just in case
	}

	namespace Instance {
		inline std::uintptr_t This = 0x0; // this basically never changes, its always 0x8 but i wont hardcode anything
		inline std::uintptr_t NameContainer = 0x0;
		inline std::uintptr_t Name = 0x0;
		inline std::uintptr_t Value = 0x0;
		inline std::uintptr_t ChildrenStart = 0x0;
		inline std::uintptr_t ChildrenEnd = 0x0;
		inline std::uintptr_t Parent = 0x0;
		inline std::uintptr_t ClassDescriptor = 0x0;
		inline std::uintptr_t ClassName = 0x0;
		inline std::uintptr_t ClassBase = 0x0;
	}

	namespace VisualEngine {
		inline std::uintptr_t RendewView = 0x0;
		inline std::uintptr_t FakeDataModel = 0x0; // im not sure why anyone uses this but ill add it
		inline std::uintptr_t ViewMatrix = 0x0;
		inline std::uintptr_t RendewJobToView = 0x0;
		inline std::uintptr_t ViewToDevice = 0x0;
		inline std::uintptr_t DeviceToSwapChain = 0x0;
	}

	namespace TaskScheduler {
		inline std::uintptr_t FPS = 0x0;
	}
}

namespace Fetcher {
	inline constexpr const wchar_t* API_HOST = L"offsets.credosdev.lol";
	inline constexpr const wchar_t* API_KEY = L""; // put your key here
	inline constexpr const wchar_t* ENDPOINT = L"/api/preview/latest/offsets.hpp"; // always grab the latest, no reason to pin a version

	// flips to true once offsets are populated, check this before using anything
	inline std::atomic<bool> Ready{ false };
	// flips to true if the fetch failed for whatever reason (bad key, not in server, network issue)
	inline std::atomic<bool> Failed{ false };

	namespace Detail {

		// does the actual http get, returns the raw response body as a string
		// throws on any winhttp failure or non-200 status
		inline std::string HttpGet(const wchar_t* host, const wchar_t* path, const wchar_t* apiKey) {
			HINTERNET hSession = WinHttpOpen(
				L"OffsetFetcher/1.1",
				WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
				WINHTTP_NO_PROXY_NAME,
				WINHTTP_NO_PROXY_BYPASS,
				0
			);
			if (!hSession) throw std::runtime_error("WinHttpOpen failed");

			HINTERNET hConnect = WinHttpConnect(hSession, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
			if (!hConnect) {
				WinHttpCloseHandle(hSession);
				throw std::runtime_error("WinHttpConnect failed");
			}

			HINTERNET hRequest = WinHttpOpenRequest(
				hConnect,
				L"GET",
				path,
				nullptr,
				WINHTTP_NO_REFERER,
				WINHTTP_DEFAULT_ACCEPT_TYPES,
				WINHTTP_FLAG_SECURE // always https
			);
			if (!hRequest) {
				WinHttpCloseHandle(hConnect);
				WinHttpCloseHandle(hSession);
				throw std::runtime_error("WinHttpOpenRequest failed");
			}

			// build the auth header, credoxy uses X-API-Key
			std::wstring authHeader = std::wstring(L"X-API-Key: ") + apiKey;
			WinHttpAddRequestHeaders(
				hRequest,
				authHeader.c_str(),
				(ULONG)-1L,
				WINHTTP_ADDREQ_FLAG_ADD
			);

			if (!WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
				WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
				WinHttpCloseHandle(hRequest);
				WinHttpCloseHandle(hConnect);
				WinHttpCloseHandle(hSession);
				throw std::runtime_error("WinHttpSendRequest failed");
			}

			if (!WinHttpReceiveResponse(hRequest, nullptr)) {
				WinHttpCloseHandle(hRequest);
				WinHttpCloseHandle(hConnect);
				WinHttpCloseHandle(hSession);
				throw std::runtime_error("WinHttpReceiveResponse failed");
			}

			// check status before reading body — 401 means bad key, 403 means not in server
			DWORD statusCode = 0;
			DWORD statusSize = sizeof(statusCode);
			WinHttpQueryHeaders(
				hRequest,
				WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
				WINHTTP_HEADER_NAME_BY_INDEX,
				&statusCode,
				&statusSize,
				WINHTTP_NO_HEADER_INDEX
			);
			if (statusCode != 200) {
				WinHttpCloseHandle(hRequest);
				WinHttpCloseHandle(hConnect);
				WinHttpCloseHandle(hSession);
				throw std::runtime_error("API returned HTTP " + std::to_string(statusCode));
			}

			// read the body in chunks, winhttp doesnt give it all at once
			std::string body;
			DWORD bytesAvailable = 0;
			while (WinHttpQueryDataAvailable(hRequest, &bytesAvailable) && bytesAvailable > 0) {
				std::vector<char> buf(bytesAvailable + 1, 0);
				DWORD bytesRead = 0;
				WinHttpReadData(hRequest, buf.data(), bytesAvailable, &bytesRead);
				body.append(buf.data(), bytesRead);
			}

			WinHttpCloseHandle(hRequest);
			WinHttpCloseHandle(hConnect);
			WinHttpCloseHandle(hSession);

			return body;
		}

		// parses the raw offsets.hpp from credoxy
		// credoxy uses two declaration styles:
		//   inline const uintptr_t Foo = REBASE(0xABCD);    -> strips REBASE, keeps raw offset
		//   inline constexpr uintptr_t Foo = 0xABCD;        -> taken as-is
		// entries marked 0x0 with "// not dumped" comments come through as 0x0, thats fine
		// doesnt care about namespace blocks since we do explicit mapping below
		inline std::unordered_map<std::string, std::uintptr_t> ParseOffsets(const std::string& src) {
			std::unordered_map<std::string, std::uintptr_t> result;

			// matches both REBASE(0x...) and plain 0x... after the = sign
			// the REBASE(...) wrapper is optional — group 2 always captures the raw hex
			static const std::regex lineRx(
				R"(\buintptr_t\s+(\w+)\s*=\s*(?:REBASE\(\s*)?(0x[0-9A-Fa-f]+))",
				std::regex::optimize
			);

			auto begin = std::sregex_iterator(src.begin(), src.end(), lineRx);
			auto end = std::sregex_iterator{};

			for (auto it = begin; it != end; ++it) {
				const std::smatch& m = *it;
				std::string name = m[1].str();
				std::uintptr_t val = std::stoull(m[2].str(), nullptr, 16);
				result[name] = val;
			}

			return result;
		}

		// maps credoxy's identifier names to your Offsets:: namespaces
		// credoxy's names dont always match 1:1 so this is explicit — easy to update when they rename things
		inline void ApplyOffsets(const std::unordered_map<std::string, std::uintptr_t>& m) {
			// leaves target at 0x0 if the key wasnt in the dump, no crash
			auto get = [&](const std::string& key, std::uintptr_t& target) {
				auto it = m.find(key);
				if (it != m.end()) target = it->second;
				};

			// globals
			// credoxy: DataModel::FakeDM -> our FakeDMPointer
			get("FakeDM", Offsets::FakeDMPointer);
			// credoxy: DataModel::DataModel is the FakeToRealDM offset (0x1F8)
			get("DataModel", Offsets::FakeToRealDM);
			// credoxy: VisualEngine::Pointer -> our VisualEnginePointer
			get("Pointer", Offsets::VisualEnginePointer);
			// credoxy: Scheduler::TaskScheduler -> our TaskSchedulerPointer
			get("TaskScheduler", Offsets::TaskSchedulerPointer);

			// ScriptContext
			// credoxy: ExtraSpace::RequireBypass
			get("RequireBypass", Offsets::ScriptContext::RequireBypass);
			// credoxy: Luau::ScriptContextToLuaState
			get("ScriptContextToLuaState", Offsets::ScriptContext::ScriptContextToLuaState);
			get("CoreState", Offsets::ScriptContext::CoreState);

			// Bytecode
			get("Pointer", Offsets::Bytecode::Pointer);
			get("Size", Offsets::Bytecode::Size);
			get("Capacity", Offsets::Bytecode::Capacity);
			get("LocalScriptByteCode", Offsets::Bytecode::LocalScriptByteCode);
			get("ModuleScriptByteCode", Offsets::Bytecode::ModuleScriptByteCode);
			// credoxy calls this IsCoreScript, but Roblox themselves use IsRobloxScript
			get("IsCoreScript", Offsets::Bytecode::IsRobloxScript);
			get("CoreState", Offsets::Bytecode::ModuleState);
			Offsets::Bytecode::ModuleFlags = Offsets::Bytecode::IsRobloxScript - 0x4;

			// DataModel
			get("Children", Offsets::DataModel::Children);
			// credoxy calls it GameId, maps to their DataModel::GameId (0x198)
			get("GameId", Offsets::DataModel::GameId);
			get("GameLoaded", Offsets::DataModel::GameLoaded);
			// credoxy: DataModel::ScriptContext — 0x440, hasnt changed in years
			get("ScriptContext", Offsets::DataModel::ScriptContext);
			get("LocalPlayer", Offsets::DataModel::LocalPlayer);

			get("This", Offsets::Instance::This);
			get("NameContainer", Offsets::Instance::NameContainer);
			get("Name", Offsets::Instance::Name);
			get("ValueBase", Offsets::Instance::Value);
			get("Parent", Offsets::Instance::Parent);
			get("ClassDescriptor", Offsets::Instance::ClassDescriptor);
			get("ClassName", Offsets::Instance::ClassName);
			get("ClassBase", Offsets::Instance::ClassBase);
			get("ChildrenStart", Offsets::Instance::ChildrenStart);
			get("ChildrenEnd", Offsets::Instance::ChildrenEnd);

			// VisualEngine
			// credoxy spells it RenderView, our typo is RendewView — keeping our name, mapping theirs
			get("RenderView", Offsets::VisualEngine::RendewView);
			get("FakeDataModel", Offsets::VisualEngine::FakeDataModel);
			get("ViewMatrix", Offsets::VisualEngine::ViewMatrix);
			// credoxy: RenderJobToView, we call it RendewJobToView
			get("RenderJobToView", Offsets::VisualEngine::RendewJobToView);
			get("ViewToDevice", Offsets::VisualEngine::ViewToDevice);
			get("DeviceToSwapChain", Offsets::VisualEngine::DeviceToSwapChain);

			// TaskScheduler
			// credoxy: Scheduler::Fps (lowercase p)
			get("Fps", Offsets::TaskScheduler::FPS);
		}

	} // namespace Detail

	// spins a detached background thread to fetch and apply offsets
	// optional callback fires when done — true = success, false = failed
	// check Fetcher::Ready before using any offsets if you dont use the callback
	inline void FetchAsync(std::function<void(bool success)> callback = nullptr) {
		std::thread([](std::function<void(bool)> cb) {
			try {
				std::string body = Detail::HttpGet(API_HOST, ENDPOINT, API_KEY);
				auto parsed = Detail::ParseOffsets(body);
				Detail::ApplyOffsets(parsed);
				Ready.store(true);
				if (cb) cb(true);
			}
			catch (...) {
				// something went wrong — bad key, not in server, network blip, whatever
				Failed.store(true);
				if (cb) cb(false);
			}
			}, std::move(callback)).detach();
	}

	// blocking version — waits up to timeoutMs for offsets to load
	// good for early init where you need offsets before anything else runs
	// returns true if loaded in time, false on timeout or failure
	inline bool FetchSync(DWORD timeoutMs = 10000) {
		FetchAsync();
		DWORD elapsed = 0;
		constexpr DWORD interval = 50; // poll every 50ms, not super precise but good enough
		while (elapsed < timeoutMs) {
			if (Ready.load())  return true;
			if (Failed.load()) return false;
			Sleep(interval);
			elapsed += interval;
		}
		return false; // timed out
	}

} // namespace Fetcher
