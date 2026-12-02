/*
 * Sdk.h
 *
 * SDK file that helps with roblox process manipulation externally.
 * C++ only and one header
 * (inspiration from kitdoescode HOWEVER i took no code from them. just the idea of this)
 *
 * author: _exthk
 * version: 1.1
 * license: MIT
 *
 * copyright (c) 2026 _exthk
 */
#pragma once
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <ntstatus.h>
#include <tlhelp32.h>

#include <string_view>
#include <cstdint>
#include <atomic>
#include <cstring>
#include <functional>
#include <mutex>
#include <memory>

// use your offsets file
#include "../offsets/Offsets.h"

// wanted to use forward declartions.
class Instance;
class ScriptContext;

// change the syscalls to a class instead of a namespace
// i just like it better
// also will be a singleton object
class Syscall final {
public:
    // grab the one instance
    static Syscall& Get() {
        static Syscall instance;
        return instance;
    }

    // no copies, no moves
    Syscall(const Syscall&) = delete;
    Syscall& operator=(const Syscall&) = delete;
    Syscall(Syscall&&) = delete;
    Syscall& operator=(Syscall&&) = delete;

    // structs needed by AttachToGame and the wrappers
    typedef struct _SYSTEM_HANDLE {
        ULONG       ProcessId;
        UCHAR       ObjectTypeNumber;
        UCHAR       Flags;
        USHORT      Handle;
        PVOID       Object;
        ACCESS_MASK GrantedAccess;
    } SYSTEM_HANDLE, * PSYSTEM_HANDLE;

    typedef struct _SYSTEM_HANDLE_INFORMATION {
        ULONG         HandleCount;
        SYSTEM_HANDLE Handles[1];
    } SYSTEM_HANDLE_INFORMATION, * PSYSTEM_HANDLE_INFORMATION;

    typedef struct _CLIENT_ID {
        HANDLE UniqueProcess;
        HANDLE UniqueThread;
    } CLIENT_ID, * PCLIENT_ID;

    typedef struct _OBJECT_ATTRIBUTES {
        ULONG           Length;
        HANDLE          RootDirectory;
        PUNICODE_STRING ObjectName;
        ULONG           Attributes;
        PVOID           SecurityDescriptor;
        PVOID           SecurityQualityOfService;
    } OBJECT_ATTRIBUTES, * POBJECT_ATTRIBUTES;

    // SystemHandleInformation = 16
    static constexpr ULONG SystemHandleInformation = 16;

    // call once before using any wrappers
    bool Init() {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_ready) return true;

        _gadget = FindGadget();
        if (!_gadget) return false;

        auto resolve = [&](SEntry& e, const char* name) {
            e.ssn = ResolveSSN(name);
            e.resolved = (e.ssn != 0);
            };

        resolve(_NtQuerySystemInformation, "NtQuerySystemInformation");
        resolve(_NtOpenProcess, "NtOpenProcess");
        resolve(_NtDuplicateObject, "NtDuplicateObject");
        resolve(_NtClose, "NtClose");
        resolve(_NtReadVirtualMemory, "NtReadVirtualMemory");
        resolve(_NtWriteVirtualMemory, "NtWriteVirtualMemory");

        _ready = true;
        return true;
    }

    // syscall wrappers — same signatures as the original

    NTSTATUS QuerySystemInformation(ULONG  SystemInformationClass,
        PVOID  SystemInformation,
        ULONG  SystemInformationLength,
        PULONG ReturnLength) {
        using Fn = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
        return Indirect<Fn>(_NtQuerySystemInformation.ssn,
            SystemInformationClass, SystemInformation,
            SystemInformationLength, ReturnLength);
    }

    NTSTATUS OpenProcess(PHANDLE            ProcessHandle,
        ACCESS_MASK        DesiredAccess,
        POBJECT_ATTRIBUTES ObjectAttributes,
        PCLIENT_ID         ClientId) {
        using Fn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);
        return Indirect<Fn>(_NtOpenProcess.ssn,
            ProcessHandle, DesiredAccess,
            ObjectAttributes, ClientId);
    }

    NTSTATUS DuplicateObject(HANDLE      SourceProcessHandle,
        HANDLE      SourceHandle,
        HANDLE      TargetProcessHandle,
        PHANDLE     TargetHandle,
        ACCESS_MASK DesiredAccess,
        ULONG       HandleAttributes,
        ULONG       Options) {
        using Fn = NTSTATUS(NTAPI*)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
        return Indirect<Fn>(_NtDuplicateObject.ssn,
            SourceProcessHandle, SourceHandle,
            TargetProcessHandle, TargetHandle,
            DesiredAccess, HandleAttributes, Options);
    }

    NTSTATUS Close(HANDLE Handle) {
        using Fn = NTSTATUS(NTAPI*)(HANDLE);
        return Indirect<Fn>(_NtClose.ssn, Handle);
    }

    NTSTATUS ReadVirtualMemory(HANDLE  ProcessHandle,
        PVOID   BaseAddress,
        PVOID   Buffer,
        SIZE_T  NumberOfBytesToRead,
        PSIZE_T NumberOfBytesRead) {
        using Fn = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
        return Indirect<Fn>(_NtReadVirtualMemory.ssn,
            ProcessHandle, BaseAddress,
            Buffer, NumberOfBytesToRead, NumberOfBytesRead);
    }

    NTSTATUS WriteVirtualMemory(HANDLE  ProcessHandle,
        PVOID   BaseAddress,
        PVOID   Buffer,
        SIZE_T  NumberOfBytesToWrite,
        PSIZE_T NumberOfBytesWritten) {
        using Fn = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
        return Indirect<Fn>(_NtWriteVirtualMemory.ssn,
            ProcessHandle, BaseAddress,
            Buffer, NumberOfBytesToWrite, NumberOfBytesWritten);
    }

private:
    Syscall() = default;

    struct SEntry {
        std::uint32_t ssn = 0;
        bool          resolved = false;
    };

    // resolved SSN entries — only what we use
    SEntry _NtQuerySystemInformation;
    SEntry _NtOpenProcess;
    SEntry _NtDuplicateObject;
    SEntry _NtClose;
    SEntry _NtReadVirtualMemory;
    SEntry _NtWriteVirtualMemory;

    void* _gadget = nullptr;
    std::uint8_t* _stub_page = nullptr;
    std::uint32_t _stub_offset = 0;
    bool          _ready = false;
    std::mutex    _mutex;

    static constexpr std::uint32_t STUB_SIZE = 22;

    // check if bytes look like a clean nt stub
    static bool IsStub(std::uint8_t* ptr) {
        return ptr[0] == 0x4C && ptr[1] == 0x8B &&
            ptr[2] == 0xD1 && ptr[3] == 0xB8;
    }

    static std::uint32_t ExtractSSN(std::uint8_t* ptr) {
        return *reinterpret_cast<std::uint32_t*>(ptr + 4);
    }

    // halo gates resolver
    static std::uint32_t ResolveSSN(const char* name) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) return 0;

        std::uint8_t* base = reinterpret_cast<std::uint8_t*>(ntdll);

        IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
        IMAGE_NT_HEADERS* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        IMAGE_EXPORT_DIRECTORY* exp = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(
            base + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);

        DWORD* names = reinterpret_cast<DWORD*>(base + exp->AddressOfNames);
        DWORD* funcs = reinterpret_cast<DWORD*>(base + exp->AddressOfFunctions);
        WORD* ords = reinterpret_cast<WORD*> (base + exp->AddressOfNameOrdinals);

        std::int32_t target_idx = -1;
        for (DWORD i = 0; i < exp->NumberOfNames; i++) {
            if (strcmp(reinterpret_cast<const char*>(base + names[i]), name) == 0) {
                target_idx = static_cast<std::int32_t>(i);
                break;
            }
        }

        if (target_idx < 0) return 0;

        std::uint8_t* target_fn = base + funcs[ords[(DWORD)target_idx]];

        // clean stub; read directly
        if (IsStub(target_fn))
            return ExtractSSN(target_fn);

        // halos gate; walk neighbors up and down
        for (DWORD delta = 1; delta < 32; delta++) {
            if (target_idx - (std::int32_t)delta >= 0) {
                std::uint8_t* above = base + funcs[ords[target_idx - (std::int32_t)delta]];
                if (IsStub(above))
                    return ExtractSSN(above) + delta;
            }
            if (target_idx + (std::int32_t)delta < (std::int32_t)exp->NumberOfNames) {
                std::uint8_t* below = base + funcs[ords[target_idx + (std::int32_t)delta]];
                if (IsStub(below))
                    return ExtractSSN(below) - delta;
            }
        }
        return 0;
    }

    // find syscall; ret gadget in ntdll .text
    static void* FindGadget() {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) return nullptr;

        std::uint8_t* base = reinterpret_cast<std::uint8_t*>(ntdll);
        IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
        IMAGE_NT_HEADERS* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);

        IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
            if (std::memcmp(sec->Name, ".text", 5) != 0) continue;

            std::uint8_t* start = base + sec->VirtualAddress;
            std::uint8_t* end = start + sec->SizeOfRawData - 2;

            for (std::uint8_t* p = start; p < end; p++) {
                if (p[0] == 0x0F && p[1] == 0x05 && p[2] == 0xC3)
                    return p;
            }
        }
        return nullptr;
    }

    // get or build a stub for the given ssn
    // serialised — stub page may be read from multiple threads
    std::uint8_t* GetOrBuildStub(std::uint32_t ssn) {
        std::lock_guard<std::mutex> lock(_mutex);

        // no gadget means Init() hasnt run yet — refuse instead of crashing
        if (!_gadget) return nullptr;

        if (!_stub_page) {
            _stub_page = reinterpret_cast<std::uint8_t*>(
                VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
            if (!_stub_page) return nullptr;
        }

        // linear scan for existing stub with this ssn
        for (std::uint32_t i = 0; i < _stub_offset; i += STUB_SIZE) {
            std::uint8_t* s = _stub_page + i;
            if (*reinterpret_cast<std::uint32_t*>(s + 1) == ssn)
                return s;
        }

        // never write past the page
        if (_stub_offset + STUB_SIZE > 0x1000) return nullptr;

        std::uint8_t* stub = _stub_page + _stub_offset;

        // mov eax, ssn
        stub[0] = 0xB8;
        *reinterpret_cast<std::uint32_t*>(stub + 1) = ssn;

        // mov r10, rcx
        stub[5] = 0x4C;
        stub[6] = 0x8B;
        stub[7] = 0xD1;

        // jmp qword ptr [rip+0]
        stub[8] = 0xFF;
        stub[9] = 0x25;
        stub[10] = 0x00;
        stub[11] = 0x00;
        stub[12] = 0x00;
        stub[13] = 0x00;

        // gadget pointer immediately after the jmp
        *reinterpret_cast<void**>(stub + 14) = _gadget;

        _stub_offset += STUB_SIZE;
        return stub;
    }

    // indirect dispatch
    template <typename Fn, typename... Args>
    NTSTATUS Indirect(std::uint32_t ssn, Args... args) {
        std::uint8_t* stub = GetOrBuildStub(ssn);
        if (!stub) return STATUS_UNSUCCESSFUL;
        return reinterpret_cast<Fn>(stub)(args...);
    }
};

// Basically the same as the my old code.
class MemoryT final {
public:
    MemoryT() = default;
    ~MemoryT();

    static constexpr bool IsValid(std::uintptr_t Address) {
        return Address >= 0x10000 && Address <= 0x7FFFFFFEFFFF;
    }

    void Init();

    std::uint32_t FindProcessID(const char* ProcessName);
    std::uint64_t FindModuleAddress(const char* ModuleName);
    HWND          GetWindowFromProcessId(DWORD PID);

    bool        AttachToGame();
    std::string ReadString(std::uintptr_t Address);

    template <typename T>
    T Read(std::uintptr_t Address);

    template <typename T>
    void Write(std::uintptr_t Address, T Value);

    std::uint32_t GetProcessID();
    std::uint64_t GetModuleAddress();
    HANDLE        GetProcess();

private:
    DWORD         PID = 0;
    std::uint64_t BaseAddress = 0x0;
    HANDLE        GameHandle = nullptr;
};

inline std::uint32_t MemoryT::GetProcessID() { return this->PID; }

inline bool MemoryT::AttachToGame() {
    // try direct open first
    HANDLE direct = OpenProcess(PROCESS_ALL_ACCESS, FALSE, this->PID);
    if (direct) {
        this->GameHandle = direct;
        return true;
    }

    // fall back to duplication
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS(NTAPI* _RtlAdjustPrivilege)(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);
    auto RtlAdjustPrivilege = (_RtlAdjustPrivilege)GetProcAddress(ntdll, "RtlAdjustPrivilege");

    BOOLEAN old_priv;
    if (RtlAdjustPrivilege)
        RtlAdjustPrivilege(20, TRUE, FALSE, &old_priv);

    NTSTATUS Status = 0;
    ULONG    Size = 0x10000;
    Syscall::PSYSTEM_HANDLE_INFORMATION hInfo = nullptr;

    do {
        if (hInfo) VirtualFree(hInfo, 0, MEM_RELEASE);
        Size *= 2;
        hInfo = (Syscall::PSYSTEM_HANDLE_INFORMATION)VirtualAlloc(NULL, Size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!hInfo) return false;

        ULONG ReturnLength = 0;
        Status = Syscall::Get().QuerySystemInformation(Syscall::SystemHandleInformation, hInfo, Size, &ReturnLength);
    } while (Status == (NTSTATUS)0xC0000004);

    if (!NT_SUCCESS(Status)) {
        VirtualFree(hInfo, 0, MEM_RELEASE);
        return false;
    }

    HANDLE Result = nullptr;
    Syscall::OBJECT_ATTRIBUTES ObjAttr = { sizeof(Syscall::OBJECT_ATTRIBUTES), nullptr, nullptr, 0, nullptr, nullptr };

    for (ULONG i = 0; i < hInfo->HandleCount; i++) {
        Syscall::SYSTEM_HANDLE SH = hInfo->Handles[i];
        if (!SH.Handle) continue;

        Syscall::CLIENT_ID CID = { (HANDLE)(ULONG_PTR)SH.ProcessId, nullptr };
        HANDLE OwnerHandle = nullptr;

        Status = Syscall::Get().OpenProcess(&OwnerHandle, PROCESS_DUP_HANDLE, &ObjAttr, &CID);
        if (!NT_SUCCESS(Status) || !OwnerHandle) continue;

        HANDLE DupHandle = nullptr;
        Status = Syscall::Get().DuplicateObject(OwnerHandle, (HANDLE)(ULONG_PTR)SH.Handle, GetCurrentProcess(), &DupHandle, PROCESS_ALL_ACCESS, 0, 0);
        Syscall::Get().Close(OwnerHandle);

        if (NT_SUCCESS(Status) && DupHandle && GetProcessId(DupHandle) == this->PID) {
            Result = DupHandle;
            break;
        }
        if (DupHandle) Syscall::Get().Close(DupHandle);
    }

    VirtualFree(hInfo, 0, MEM_RELEASE);
    this->GameHandle = Result;
    return this->GameHandle != nullptr;
}

inline HANDLE MemoryT::GetProcess() { return this->GameHandle; }

inline std::uint64_t MemoryT::FindModuleAddress(const char* ModuleName) {
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, this->PID);
    if (hSnapshot == INVALID_HANDLE_VALUE) return 0;

    MODULEENTRY32 ModEntry;
    ModEntry.dwSize = sizeof(MODULEENTRY32);

    std::uint64_t BaseAddr = 0;

    if (Module32First(hSnapshot, &ModEntry)) {
        do {
            if (_stricmp(ModEntry.szModule, ModuleName) == 0) {
                BaseAddr = reinterpret_cast<std::uint64_t>(ModEntry.modBaseAddr);
                break;
            }
        } while (Module32Next(hSnapshot, &ModEntry));
    }

    CloseHandle(hSnapshot);
    this->BaseAddress = BaseAddr;
    return BaseAddr;
}

inline std::uint64_t MemoryT::GetModuleAddress() { return this->BaseAddress; }

template <typename T>
inline T MemoryT::Read(std::uintptr_t Address) {
    T Buffer{};
    NTSTATUS Status = Syscall::Get().ReadVirtualMemory(this->GameHandle, (PVOID)Address, &Buffer, sizeof(T), nullptr);
    if (Status >= 0) return Buffer;
    return T{};
}

template <typename T>
inline void MemoryT::Write(std::uintptr_t Address, T Value) {
    SIZE_T BytesWritten;
    Syscall::Get().WriteVirtualMemory(this->GameHandle, (PVOID)Address, &Value, sizeof(T), &BytesWritten);
}

inline MemoryT::~MemoryT() {
    if (GameHandle) Syscall::Get().Close(GameHandle);
}

inline std::uint32_t MemoryT::FindProcessID(const char* ProcessName) {
    HANDLE Snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (Snapshot == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32 Entry;
    Entry.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(Snapshot, &Entry)) {
        do {
            if (_stricmp(Entry.szExeFile, ProcessName) == 0) {
                CloseHandle(Snapshot);
                this->PID = Entry.th32ProcessID;
                return this->PID;
            }
        } while (Process32Next(Snapshot, &Entry));
    }

    CloseHandle(Snapshot);
    return 0;
}

inline std::string MemoryT::ReadString(std::uintptr_t Address) {
    if (!Address || !IsValid(Address)) return "";
    int Size = Read<int>(Address + 0x10);
    if (Size <= 0 || Size > 255) return "";
    std::uintptr_t PStr = (Size >= 16) ? Read<std::uintptr_t>(Address) : Address;
    if (!PStr || !IsValid(PStr)) return "";
    char Buf[256] = { 0 };
    Syscall::Get().ReadVirtualMemory(this->GameHandle, (PVOID)PStr, Buf, Size, nullptr);
    return std::string(Buf, Size);
}

inline void MemoryT::Init() {
    Syscall::Get().Init();
    this->FindProcessID("RobloxPlayerBeta.exe");
    this->FindModuleAddress("RobloxPlayerBeta.exe");
    if (!AttachToGame()) return;
}

inline HWND MemoryT::GetWindowFromProcessId(DWORD PID) {
    struct HandleData {
        DWORD ProcessId;
        HWND  WindowHandle;
    };

    HandleData Data = { PID, nullptr };

    auto EnumWindowsCallback = [](HWND Hwnd, LPARAM LParam) -> BOOL {
        HandleData& Data = *reinterpret_cast<HandleData*>(LParam);
        DWORD WindowPid = 0;
        GetWindowThreadProcessId(Hwnd, &WindowPid);

        if (WindowPid == Data.ProcessId) {
            if (IsWindowVisible(Hwnd) && GetWindow(Hwnd, GW_OWNER) == nullptr) {
                Data.WindowHandle = Hwnd;
                return FALSE;
            }
        }
        return TRUE;
        };

    EnumWindows(EnumWindowsCallback, reinterpret_cast<LPARAM>(&Data));
    return Data.WindowHandle;
}

inline MemoryT* GetMemory() {
    static MemoryT Instance;
    return &Instance;
}

// Kept it as a macro since i was getting weird issues using smart pointers
#define Memory GetMemory()

// Structs to help.
struct ViewMatrix {
    float m[4][4];
};
struct Vector3 {
    float x, y, z;
};
struct Vector2 {
    float x, y;
};
struct Matrix3x3 {
    float m00, m01, m02;
    float m10, m11, m12;
    float m20, m21, m22;
};
// Change from RBX::Instance to just Instance.
class Instance {
public:
    std::uintptr_t Self = 0x0;

    Instance() = default;
    explicit Instance(std::uintptr_t a) : Self(a) {}

    bool Valid() const { return this->Self != 0 && Memory->IsValid(this->Self); }

    explicit operator bool() const { return this->Valid(); }
    bool operator==(const Instance& OtherInstance) const { return this->Self == OtherInstance.Self; }
    bool operator!=(const Instance& OtherInstance) const { return this->Self != OtherInstance.Self; }

    std::string_view Name() const {
        if (!this->Valid()) return {};
        auto NameContainer = Memory->Read<std::uintptr_t>(this->Self + Offsets::Instance::NameContainer);
        if (!Memory->IsValid(NameContainer)) return {};
        return std::string_view(Memory->ReadString(NameContainer + Offsets::Instance::Name));
    }

    Instance Parent() const {
        if (!this->Valid()) return {};
        return Instance(Memory->Read<std::uintptr_t>(this->Self + Offsets::Instance::Parent));
    }

    std::vector<Instance> Children() const {
        std::vector<Instance> out;
        if (!this->Valid()) return out;

        auto Container = Memory->Read<std::uintptr_t>(this->Self + Offsets::Instance::ChildrenStart);
        if (!Memory->IsValid(Container)) return out;

        auto start = Memory->Read<std::uintptr_t>(Container);
        auto end = Memory->Read<std::uintptr_t>(Container + Offsets::Instance::ChildrenEnd);

        if (!start || !end || end <= start || (end - start) > 0x10000) return out;

        for (auto ptr = start; ptr < end; ptr += 0x8) {
            auto child = Memory->Read<std::uintptr_t>(ptr);
            if (!child || !Memory->IsValid(child)) continue;
            out.emplace_back(child);
        }
        return out;
    }

    Instance FindFirstChild(const std::string& nm) const {
        for (auto& c : this->Children()) {
            if (c.Name() == nm) return c;
        }
        return {};
    }

    template <typename T> T As() const { return T(Self); }
};
// ModuleScript mainly used to external execution.
class ModuleScript final : public Instance {
private:
    std::uintptr_t MaxModuleFlags = 0x100000000;
    std::uintptr_t Embedded = 0x0;
    std::uintptr_t OriginalPtr = 0x0;
    std::uintptr_t OriginalSize = 0x0;
    LPVOID NewMem = nullptr;
public:
    ModuleScript(const Instance& OtherInstance) : Instance(OtherInstance) {}
    explicit ModuleScript(std::uintptr_t A) : Instance(A) {}
    
    inline void ClearModuleState() const {
        if (!this->Valid()) return;
        Memory->Write<int>(this->Self + Offsets::Bytecode::ModuleState, 0);
    }

    inline void WriteIsRobloxScript() const {
        if (!this->Valid()) return;
        Memory->Write<std::uintptr_t>(this->Self + Offsets::Bytecode::IsRobloxScript, 0x1);
    }

    void SpoofWith(std::uintptr_t Instance);
    bool SetBytecode(const std::string& Bytecode);
    void RevertBytecode();

    inline bool BytecodePatched() const { return this->NewMem != nullptr; }
};
// ModuleScript decls
inline bool ModuleScript::SetBytecode(const std::string& Bytecode) {
    if (!this->Valid() || Bytecode.empty()) return false;

    std::vector<char> bytes = std::vector<char>(Bytecode.begin(), Bytecode.end());
    std::size_t size = bytes.size();

    this->Embedded = Memory->Read<std::uintptr_t>(this->Self + Offsets::Bytecode::ModuleScriptByteCode);
    if (!this->Embedded) return false;

    this->OriginalPtr = Memory->Read<std::uintptr_t>(this->Embedded + Offsets::Bytecode::Pointer);
    this->OriginalSize = Memory->Read<std::uint64_t>(this->Embedded + Offsets::Bytecode::Size);

    this->NewMem = VirtualAllocEx(Memory->GetProcess(), nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    if (!this->NewMem) return false;

    SIZE_T written;
    if (WriteProcessMemory(Memory->GetProcess(), this->NewMem, bytes.data(), size, &written)) {
        VirtualFreeEx(Memory->GetProcess(), this->NewMem, 0, MEM_RELEASE);
        this->NewMem = nullptr;
        return false;
    }

    Memory->Write<std::uintptr_t>(this->Embedded + Offsets::Bytecode::Pointer, reinterpret_cast<std::uintptr_t>(this->NewMem));
    Memory->Write<std::uint64_t>(this->Embedded + Offsets::Bytecode::Size, static_cast<std::uint64_t>(size));

    const auto patched = Memory->Read<std::uintptr_t>(this->Embedded + Offsets::Bytecode::Pointer);
    const auto patched_size = Memory->Read<std::uint64_t>(this->Embedded + Offsets::Bytecode::Size);
    if (patched != reinterpret_cast<std::uintptr_t>(this->NewMem) || patched_size != size) {
        VirtualFreeEx(Memory->GetProcess(), this->NewMem, 0, MEM_RELEASE);
        this->NewMem = nullptr;
        this->OriginalPtr = 0x0;
        this->OriginalSize = 0x0;
        this->Embedded = 0x0;
        return false;
    }

    return true;
}
inline void ModuleScript::RevertBytecode() {
    if (!this->Embedded || !this->NewMem) return;

    Memory->Write<std::uintptr_t>(this->Embedded + Offsets::Bytecode::Pointer, this->OriginalPtr);
    Memory->Write<std::uintptr_t>(this->Embedded + Offsets::Bytecode::Size, this->OriginalSize);

    VirtualFreeEx(Memory->GetProcess(), this->NewMem, 0, MEM_RELEASE);

    this->Embedded = 0x0;
    this->OriginalSize = 0x0;
    this->OriginalPtr = 0x0;
    this->NewMem = nullptr;
}
inline void ModuleScript::SpoofWith(std::uintptr_t Instance) {
    Memory->Write<std::uintptr_t>(this->Self + 0x8, Instance);
}
// ScriptContext class
class ScriptContext final : public Instance {
public:
    ScriptContext(const Instance& OtherInstance) : Instance(OtherInstance) {}
    explicit ScriptContext(std::uintptr_t A) : Instance(A) {}

    ScriptContext GetScriptContext(Instance DataModel) {
        return DataModel.FindFirstChild("Script Context").As<ScriptContext>();
    }

    void SetRequireBypass(Instance DataModel) {
        Memory->Write<bool>(this->GetScriptContext(DataModel).Self + Offsets::ScriptContext::RequireBypass, true);
    }
};
// TaskScheduler class
class TaskScheduler final {
public:
    std::uintptr_t Self = 0x0;
    template <typename T> T As() { return T(this->Self); }

    TaskScheduler GetTaskScheduler() {
        return TaskScheduler(Memory->Read<std::uintptr_t>(Memory->GetModuleAddress() + Offsets::TaskSchedulerPointer)).As<TaskScheduler>();
    }

    TaskScheduler GetFPS() {
        return TaskScheduler(Memory->Read<std::uintptr_t>(this->GetTaskScheduler().Self + Offsets::TaskScheduler::FPS));
    }

    void WriteFPS(float val) {
        Memory->Write<float>(this->GetTaskScheduler().Self + Offsets::TaskScheduler::FPS, val);
    }
};
// VisualEngine class
class VisualEngine final {
public:
    std::uintptr_t Self = 0x0;
    
    std::uintptr_t GetVisualEngine() {
        return Memory->Read<std::uintptr_t>(Memory->GetModuleAddress() + Offsets::VisualEnginePointer);
    }

    ViewMatrix GetViewMatrix() { return Memory->Read<ViewMatrix>(this->GetVisualEngine() + Offsets::VisualEngine::ViewMatrix); }
};

// Get Globals
namespace Globals {
    inline Instance GetDM() {
        std::uintptr_t FakeDataModel = Memory->Read<std::uintptr_t>(Memory->GetModuleAddress() + Offsets::FakeDMPointer);
        return Instance(Memory->Read<std::uintptr_t>(FakeDataModel + Offsets::FakeToRealDM));
    }

    inline ModuleScript GetEventConnection() {
        return GetDM()
            .FindFirstChild("CoreGui")
            .FindFirstChild("RobloxGui")
            .FindFirstChild("Modules")
            .FindFirstChild("Common")
            .FindFirstChild("EventConnection")
            .As<ModuleScript>();
    }

    inline ModuleScript GetPlayerListManager() {
        return GetDM()
            .FindFirstChild("CoreGui")
            .FindFirstChild("RobloxGui")
            .FindFirstChild("Modules")
            .FindFirstChild("PlayerList")
            .FindFirstChild("PlayerListManager")
            .As<ModuleScript>();
    }

    inline Instance DataModel = Instance(0);
    inline Instance LocalPlayer = Instance(0);
    inline VisualEngine VE = VisualEngine(0);
    inline ScriptContext SC = ScriptContext(0);

    inline ModuleScript EventConnection = ModuleScript(0);
    inline ModuleScript PlayerListManager = ModuleScript(0);

    inline void Populate() {
        DataModel = GetDM();
        VE.GetVisualEngine();
        SC.GetScriptContext(DataModel);
        // scripts
        EventConnection = GetEventConnection();
        PlayerListManager = GetPlayerListManager();

        Instance Players = DataModel.FindFirstChild("Players");
        LocalPlayer = Instance(Memory->Read<std::uintptr_t>(Players.Self + Offsets::DataModel::LocalPlayer));
    }
} // namespace Globals

// simple TPHandler i added for fun
class TPHandler final {
private:
    Instance DataModel = Instance(0);
    std::uint64_t GameID = 0x0;
    bool IsInGame = false;
public:
    void StartTPHandler();
    bool InGame();
    std::uint64_t GetGameID();
};
// TPHandler decls
inline bool TPHandler::InGame() {
    if (!Memory->GetProcess()) return false;

    this->DataModel = Globals::GetDM();
    if (!this->DataModel.Valid()) return false;

    // "LuaApp" is the main screen. "Ugc" is the DataModel in the game
    if (this->DataModel.Name() == "LuaApp") return false;

    this->GameID = Memory->Read<std::uint64_t>(this->DataModel.Self + Offsets::DataModel::GameId);
    this->IsInGame = Memory->Read<bool>(this->DataModel.Self + Offsets::DataModel::GameLoaded);

    // is true now
    return true;
}

inline std::uint64_t TPHandler::GetGameID() { return this->GameID; }

// GLobal Instance
inline TPHandler TeleportHandler;

inline std::function<bool(std::uint64_t)> OnGameChanged;
inline std::atomic<bool> TPWatchReset{ false };

inline void TPHandler::StartTPHandler() {
    static std::atomic<bool> Started{ false };
    bool Expected = false;
    if (!Started.compare_exchange_strong(Expected, true)) return;

    std::thread([] {
        std::uintptr_t LastDataModel = 0x0;
        std::uint64_t LastGameId = 0x0;
        int SettleTicks = -1; // >= 0 while a new place is settling

        for (;;) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));

            if (TPWatchReset.exchange(false)) {
                LastDataModel = 0x0;
                LastGameId = 0x0;
                SettleTicks = -1;
                continue;
            }

            if (!Memory->GetProcess()) continue;

            Instance SnapshotOfDataModel = Globals::GetDM();
            if (!SnapshotOfDataModel.Valid() || SnapshotOfDataModel.Name() == "LuaApp") {
                SettleTicks = -1;
                continue;
            }

            const std::uint64_t GameId = Memory->Read<std::uint64_t>(SnapshotOfDataModel.Self + Offsets::DataModel::GameId);
            
            if (LastDataModel == 0) {
                LastDataModel = SnapshotOfDataModel.Self;
                LastGameId = GameId;
            }

            if (SnapshotOfDataModel.Self != LastDataModel || (GameId != 0 && GameId != LastGameId)) {
                LastDataModel = SnapshotOfDataModel.Self;
                LastGameId = GameId;
                SettleTicks = 6; // 3 seconds
                // log if you want or not, but this means we have logged into a new game
                continue;
            }

            if (SettleTicks < 0) continue;
            if (SettleTicks > 0) --SettleTicks; continue;

            if (OnGameChanged) OnGameChanged(GameId);
        }
    }).detach();
}
