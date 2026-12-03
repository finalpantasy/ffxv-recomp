/* restore.c -- checkpoint restore prototype (Track B).
 *
 * Maps every checkpoint region at its original base, then recreates threads
 * with their captured CONTEXTs (TEB contents patched to the new TEB address and
 * retaining the captured PEB). Logs the first failures so the restore can be
 *
 * Build: cl /nologo /O2 restore.c /Fe:restore.exe
 * Usage: restore.exe <checkpoint-dir>
 */
#define COBJMACROS
#include <windows.h>
#include <d3d11.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

typedef struct { uint64_t base, size; uint32_t protect, type; uint64_t file_offset; uint32_t bytes, pad; } Region;
typedef struct {
    uint32_t attributes, dll_name, module_handle, iat, int_table, bound_iat, unload_iat, timestamp;
} DelayDescriptor;

static uint64_t g_game_code_start, g_game_code_end;
static ID3D11Device *g_fresh_device;
static ID3D11DeviceContext *g_fresh_context;
static IDXGISwapChain *g_fresh_swapchain;
static HWND g_fresh_window;

typedef struct {
    CONTEXT ctx;
    unsigned char teb[0x1000];
    int gui_thread;
} ThreadStart;

static DWORD WINAPI restored_thread_entry(LPVOID parameter)
{
    ThreadStart *start = (ThreadStart *)parameter;
    unsigned char *teb = (unsigned char *)NtCurrentTeb();
    typedef VOID (WINAPI *RestoreContextFn)(PCONTEXT, PVOID);
    RestoreContextFn restore_context = (RestoreContextFn)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "RtlRestoreContext");
    if (!restore_context) return 1;
    memcpy(teb, start->teb, 0x1000);
    *(void **)(teb + 0x30) = teb;
    if (start->gui_thread) {
        *(uint64_t *)(teb + 0x70) = 0;
        *(uint64_t *)(teb + 0x78) = 0;
    }
    restore_context(&start->ctx, NULL);
    return 1;
}


static BOOL WINAPI restored_get_message_a(LPMSG msg, HWND window, UINT first, UINT last)
{
    if (PeekMessageA(msg, window, first, last, PM_REMOVE | PM_NOYIELD))
        return msg->message == WM_QUIT ? 0 : 1;
    if (msg) ZeroMemory(msg, sizeof(*msg));
    Sleep(1);
    return 1;
}

static DWORD prot_from_ckpt(uint32_t p)
{
    if ((p & 0xFF) == PAGE_WRITECOPY)
        return (p & ~0xFF) | PAGE_READWRITE;
    if ((p & 0xFF) == PAGE_EXECUTE_WRITECOPY)
        return (p & ~0xFF) | PAGE_EXECUTE_READWRITE;
    return p ? p : PAGE_READWRITE;
}

static int read64_checked(uint64_t address, uint64_t *value)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery((LPCVOID)(uintptr_t)address, &mbi, sizeof(mbi)) ||
        mbi.State != MEM_COMMIT || (mbi.Protect & 0xFF) == PAGE_NOACCESS ||
        (mbi.Protect & PAGE_GUARD)) return 0;
    *value = *(uint64_t *)(uintptr_t)address;
    return 1;
}

static LRESULT CALLBACK restore_window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    return DefWindowProcW(window, message, wparam, lparam);
}

static HRESULT create_fresh_swapchain(void)
{
    WNDCLASSEXW window_class;
    DXGI_SWAP_CHAIN_DESC desc;
    IDXGIDevice *dxgi_device = NULL;
    IDXGIAdapter *adapter = NULL;
    IDXGIFactory *factory = NULL;
    HRESULT hr;
    memset(&window_class, 0, sizeof(window_class));
    window_class.cbSize = sizeof(window_class);
    window_class.lpfnWndProc = restore_window_proc;
    window_class.hInstance = GetModuleHandleW(NULL);
    window_class.lpszClassName = L"FFXVRestoreWindow";
    if (!RegisterClassExW(&window_class) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
        return HRESULT_FROM_WIN32(GetLastError());
    g_fresh_window = CreateWindowExW(0, window_class.lpszClassName, L"FFXV Restore",
        WS_OVERLAPPEDWINDOW, -3000, -3000, 1280, 720, NULL, NULL,
        window_class.hInstance, NULL);
    if (!g_fresh_window) return HRESULT_FROM_WIN32(GetLastError());
    hr = ID3D11Device_QueryInterface(g_fresh_device, &IID_IDXGIDevice, (void **)&dxgi_device);
    if (SUCCEEDED(hr)) hr = IDXGIDevice_GetAdapter(dxgi_device, &adapter);
    if (SUCCEEDED(hr)) hr = IDXGIAdapter_GetParent(adapter, &IID_IDXGIFactory, (void **)&factory);
    memset(&desc, 0, sizeof(desc));
    desc.BufferDesc.Width = 1280;
    desc.BufferDesc.Height = 720;
    desc.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    desc.BufferDesc.RefreshRate.Numerator = 60;
    desc.BufferDesc.RefreshRate.Denominator = 1;
    desc.SampleDesc.Count = 1;
    desc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    desc.BufferCount = 2;
    desc.OutputWindow = g_fresh_window;
    desc.Windowed = TRUE;
    desc.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;
    if (SUCCEEDED(hr)) hr = IDXGIFactory_CreateSwapChain(factory, (IUnknown *)g_fresh_device, &desc, &g_fresh_swapchain);
    if (factory) IUnknown_Release(factory);
    if (adapter) IUnknown_Release(adapter);
    if (dxgi_device) IUnknown_Release(dxgi_device);
    if (FAILED(hr)) {
        fprintf(stderr, "  fresh swapchain failed 0x%lx\n", (unsigned long)hr);
        return hr;
    }
    fprintf(stderr, "  fresh swapchain 0x%p vtable 0x%p window 0x%p\n",
        (void *)g_fresh_swapchain, *(void **)g_fresh_swapchain, (void *)g_fresh_window);
    return S_OK;
}

static void replace_configured_swapchains(const char *checkpoint_dir)
{
    char path[MAX_PATH];
    char buffer[4096];
    HANDLE file;
    DWORD got = 0;
    if (!g_fresh_swapchain) return;
    _snprintf(path, sizeof(path), "%s\\swapchain_replacements.txt", checkpoint_dir);
    file = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return;
    ReadFile(file, buffer, sizeof(buffer) - 1, &got, NULL);
    buffer[got] = 0;
    CloseHandle(file);
    char *line = strtok(buffer, "\r\n");
    while (line) {
        uint64_t address = strtoull(line, NULL, 0);
        uint64_t old_swapchain;
        if (read64_checked(address, &old_swapchain)) {
            write_pointer(address, (uint64_t)(uintptr_t)g_fresh_swapchain);
            fprintf(stderr, "  replaced swapchain reference 0x%llx: 0x%llx -> 0x%p\n",
                (unsigned long long)address, (unsigned long long)old_swapchain, (void *)g_fresh_swapchain);
        }
        line = strtok(NULL, "\r\n");
    }
}

static int replace_render_device(const char *checkpoint_dir)
{
    char path[MAX_PATH];
    char buffer[256];
    HANDLE file;
    DWORD got = 0;
    unsigned long long singleton_rva, device_offset, context_offset, window_offset = 0xFFFFFFFFFFFFFFFFULL;
    uint64_t singleton, old_device, old_context;
    D3D_FEATURE_LEVEL feature_level;
    HRESULT hr;
    int parsed;
    _snprintf(path, sizeof(path), "%s\\render_state.txt", checkpoint_dir);
    file = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    ReadFile(file, buffer, sizeof(buffer) - 1, &got, NULL);
    buffer[got] = 0;
    CloseHandle(file);
    parsed = sscanf(buffer, "%llx %llx %llx %llx", &singleton_rva, &device_offset, &context_offset, &window_offset);
    if (parsed < 3) return 0;
    if (!read64_checked(g_game_code_start + singleton_rva, &singleton) ||
        !read64_checked(singleton + device_offset, &old_device) ||
        !read64_checked(singleton + context_offset, &old_context)) {
        fprintf(stderr, "  render state addresses are not readable\n");
        return 0;
    }
    hr = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION,
        &g_fresh_device, &feature_level, &g_fresh_context);
    if (FAILED(hr)) {
        fprintf(stderr, "  fresh D3D11 device failed 0x%lx\n", (unsigned long)hr);
        return 0;
    }
    *(uint64_t *)(uintptr_t)(singleton + device_offset) = (uint64_t)(uintptr_t)g_fresh_device;
    *(uint64_t *)(uintptr_t)(singleton + context_offset) = (uint64_t)(uintptr_t)g_fresh_context;
    fprintf(stderr,
        "  fresh D3D11 device 0x%p context 0x%p feature 0x%x; replaced device 0x%llx context 0x%llx\n",
        (void *)g_fresh_device, (void *)g_fresh_context, (unsigned)feature_level,
        (unsigned long long)old_device, (unsigned long long)old_context);
    create_fresh_swapchain();
    if (window_offset != 0xFFFFFFFFFFFFFFFFULL && g_fresh_window) {
        uint64_t old_window;
        if (read64_checked(singleton + window_offset, &old_window)) {
            *(uint64_t *)(uintptr_t)(singleton + window_offset) = (uint64_t)(uintptr_t)g_fresh_window;
            fprintf(stderr, "  replaced renderer window 0x%llx -> 0x%p\n",
                (unsigned long long)old_window, (void *)g_fresh_window);
        }
    }
    replace_configured_swapchains(checkpoint_dir);
    return 1;
}

static int resume_gui_message_wait(CONTEXT *ctx)
{
    uint64_t slot, end, game_return;
    MEMORY_BASIC_INFORMATION mbi;
    FARPROC get_message = GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetMessageA");
    if (!get_message || !VirtualQuery((LPCVOID)(uintptr_t)ctx->Rsp, &mbi, sizeof(mbi))) return 0;
    end = (uint64_t)(uintptr_t)mbi.BaseAddress + mbi.RegionSize;
    for (slot = ctx->Rsp + 0x28; slot + 8 <= end && slot < ctx->Rsp + 0x400; slot += 8) {
        uint64_t saved[5], original;
        int32_t displacement;
        uint64_t iat;
        DWORD old_protect;
        int i;
        if (!read64_checked(slot, &game_return) || game_return < g_game_code_start ||
            game_return >= g_game_code_end) continue;
        memcpy(&displacement, (const void *)(uintptr_t)(game_return - 4), 4);
        iat = game_return + displacement;
        if (!read64_checked(iat, &original) || original != (uint64_t)(uintptr_t)get_message) continue;
        for (i = 0; i < 5; i++) if (!read64_checked(slot - (i + 1) * 8, &saved[i])) return 0;
        if (!VirtualProtect((LPVOID)(uintptr_t)iat, 8, PAGE_READWRITE, &old_protect)) return 0;
        *(uint64_t *)(uintptr_t)iat = (uint64_t)(uintptr_t)restored_get_message_a;
        VirtualProtect((LPVOID)(uintptr_t)iat, 8, old_protect, &old_protect);
        ctx->Rbx = saved[0];
        ctx->Rbp = saved[1];
        ctx->Rsi = saved[2];
        ctx->Rdi = saved[3];
        ctx->R14 = saved[4];
        ctx->Rip = game_return;
        ctx->Rsp = slot + 8;
        ctx->Rax = 1;
        ZeroMemory((void *)(uintptr_t)(ctx->Rsp + 0x20), sizeof(MSG));
        fprintf(stderr, "  resumed GUI message loop at game rip 0x%llx rsp 0x%llx\n",
            (unsigned long long)ctx->Rip, (unsigned long long)ctx->Rsp);
        return 1;
    }
    return 0;
}

static int repair_multi_handle_group(HANDLE source, CONTEXT *ctx)
{
    uint64_t old_wait[5], old_all[7], new_all[7];
    uint64_t stack, end, candidate;
    MEMORY_BASIC_INFORMATION stack_mbi;
    static const uint16_t offsets[7] = { 0x60, 0x68, 0x70, 0x78, 0x80, 0x88, 0x90 };
    int i;
    if (ctx->Rcx != 5) return 0;
    for (i = 0; i < 5; i++) if (!read64_checked(ctx->Rdx + i * 8, &old_wait[i])) return 0;
    if (!VirtualQuery((LPCVOID)(uintptr_t)ctx->Rsp, &stack_mbi, sizeof(stack_mbi))) return 0;
    stack = ctx->Rsp;
    end = (uint64_t)(uintptr_t)stack_mbi.BaseAddress + stack_mbi.RegionSize;
    for (; stack + 8 <= end; stack += 8) {
        uint64_t object;
        if (!read64_checked(stack, &candidate)) continue;
        object = candidate;
        for (i = 0; i < 7; i++) if (!read64_checked(object + offsets[i], &old_all[i])) break;
        if (i != 7) continue;
        if (old_all[3] != old_wait[0] || old_all[0] != old_wait[1] ||
            old_all[1] != old_wait[2] || old_all[2] != old_wait[3] ||
            old_all[5] != old_wait[4]) continue;
        for (i = 0; i < 7; i++) {
            HANDLE duplicated = NULL;
            if (!DuplicateHandle(source, (HANDLE)(uintptr_t)old_all[i], GetCurrentProcess(),
                    &duplicated, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                int j;
                for (j = 0; j < i; j++) CloseHandle((HANDLE)(uintptr_t)new_all[j]);
                fprintf(stderr, "  duplicate handle 0x%llx failed %lu\n",
                    (unsigned long long)old_all[i], GetLastError());
                return -1;
            }
            new_all[i] = (uint64_t)(uintptr_t)duplicated;
        }
        for (i = 0; i < 7; i++) *(uint64_t *)(uintptr_t)(object + offsets[i]) = new_all[i];
        *(uint64_t *)(uintptr_t)(ctx->Rdx + 0 * 8) = new_all[3];
        *(uint64_t *)(uintptr_t)(ctx->Rdx + 1 * 8) = new_all[0];
        *(uint64_t *)(uintptr_t)(ctx->Rdx + 2 * 8) = new_all[1];
        *(uint64_t *)(uintptr_t)(ctx->Rdx + 3 * 8) = new_all[2];
        *(uint64_t *)(uintptr_t)(ctx->Rdx + 4 * 8) = new_all[5];
        fprintf(stderr, "  repaired seven-handle group at 0x%llx\n",
            (unsigned long long)object);
        return 1;
    }
    return 0;
}

static int resume_wait_multiple_at_game(CONTEXT *ctx)
{
    uint64_t host_rsp = ctx->Rsp + 8;
    uint64_t frame = host_rsp + 0x2C0;
    uint64_t values[9];
    int i;
    for (i = 0; i < 9; i++) if (!read64_checked(frame + i * 8, &values[i])) return 0;
    if (!read64_checked(frame + 0x40, &ctx->Rbx) ||
        !read64_checked(frame + 0x48, &ctx->Rsi) ||
        !read64_checked(frame + 0x50, &ctx->Rdi)) return 0;
    if (values[5] < g_game_code_start || values[5] >= g_game_code_end) return 0;
    ctx->R15 = values[0];
    ctx->R14 = values[1];
    ctx->R13 = values[2];
    ctx->R12 = values[3];
    ctx->Rdi = values[4];
    ctx->Rip = values[5];
    ctx->Rsp = frame + 0x30;
    ctx->Rax = 0x102;
    fprintf(stderr, "  resumed past host wait frame to game rip 0x%llx rsp 0x%llx\n",
        (unsigned long long)ctx->Rip, (unsigned long long)ctx->Rsp);
    return 1;
}

static int resume_wait_single_at_game(CONTEXT *ctx)
{
    uint64_t host_rsp = ctx->Rsp + 8;
    uint64_t values[4];
    int i;
    for (i = 0; i < 4; i++) if (!read64_checked(host_rsp + 0x80 + i * 8, &values[i])) return 0;
    if (values[3] < g_game_code_start || values[3] >= g_game_code_end) return 0;
    if (!read64_checked(host_rsp + 0xA0, &ctx->Rbx)) return 0;
    ctx->R14 = values[0];
    ctx->Rdi = values[1];
    ctx->Rsi = values[2];
    ctx->Rip = values[3];
    ctx->Rsp = host_rsp + 0xA0;
    ctx->Rax = 0;
    fprintf(stderr, "  resumed past single wait to game rip 0x%llx rsp 0x%llx\n",
        (unsigned long long)ctx->Rip, (unsigned long long)ctx->Rsp);
    return 1;
}

static int address_in_module(uint64_t address, const wchar_t *name)
{
    HMODULE module = GetModuleHandleW(name);
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS64 *nt;
    if (!module) return 0;
    dos = (IMAGE_DOS_HEADER *)module;
    nt = (IMAGE_NT_HEADERS64 *)((unsigned char *)module + dos->e_lfanew);
    return address >= (uint64_t)(uintptr_t)module &&
        address < (uint64_t)(uintptr_t)module + nt->OptionalHeader.SizeOfImage;
}

static void preload_checkpoint_dlls(const char *checkpoint_dir)
{
    char path[MAX_PATH];
    HANDLE file;
    char buffer[4096];
    DWORD got = 0;
    _snprintf(path, sizeof(path), "%s\\preload_dlls.txt", checkpoint_dir);
    file = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return;
    ReadFile(file, buffer, sizeof(buffer) - 1, &got, NULL);
    buffer[got] = 0;
    CloseHandle(file);
    char *line = strtok(buffer, "\r\n");
    while (line) {
        wchar_t wide[MAX_PATH];
        if (MultiByteToWideChar(CP_UTF8, 0, line, -1, wide, MAX_PATH)) {
            HMODULE module = LoadLibraryW(wide);
            fprintf(stderr, "  preload %s: %s err %lu\n", line, module ? "ok" : "failed", GetLastError());
        }
        line = strtok(NULL, "\r\n");
    }
}

static uint64_t delay_pointer(uint64_t base, uint32_t attributes, uint64_t value)
{
    return (attributes & 1) ? base + value : value;
}

static int write_pointer(uint64_t address, uint64_t value)
{
    DWORD old_protect;
    if (!VirtualProtect((LPVOID)(uintptr_t)address, 8, PAGE_READWRITE, &old_protect)) return 0;
    *(uint64_t *)(uintptr_t)address = value;
    VirtualProtect((LPVOID)(uintptr_t)address, 8, old_protect, &old_protect);
    return 1;
}

static uint64_t find_captured_export(uint64_t base, const char *name, uint16_t ordinal)
{
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)(uintptr_t)base;
    IMAGE_NT_HEADERS64 *nt;
    IMAGE_EXPORT_DIRECTORY *exports;
    DWORD *functions, *names;
    WORD *ordinals;
    DWORD i;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    nt = (IMAGE_NT_HEADERS64 *)(uintptr_t)(base + dos->e_lfanew);
    exports = (IMAGE_EXPORT_DIRECTORY *)(uintptr_t)(base +
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    functions = (DWORD *)(uintptr_t)(base + exports->AddressOfFunctions);
    if (!name) {
        DWORD index = (DWORD)ordinal - exports->Base;
        return index < exports->NumberOfFunctions ? base + functions[index] : 0;
    }
    names = (DWORD *)(uintptr_t)(base + exports->AddressOfNames);
    ordinals = (WORD *)(uintptr_t)(base + exports->AddressOfNameOrdinals);
    for (i = 0; i < exports->NumberOfNames; i++) {
        const char *candidate = (const char *)(uintptr_t)(base + names[i]);
        if (strcmp(candidate, name) == 0) return base + functions[ordinals[i]];
    }
    return 0;
}

static int resolve_delay_imports_at(uint64_t base, const char *captured_dll, uint64_t captured_base)
{
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)(uintptr_t)base;
    IMAGE_NT_HEADERS64 *nt;
    DWORD directory_rva;
    DelayDescriptor *descriptors;
    int d, total = 0, failed = 0;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    nt = (IMAGE_NT_HEADERS64 *)(uintptr_t)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    directory_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress;
    if (!directory_rva) return 0;
    descriptors = (DelayDescriptor *)(uintptr_t)(base + directory_rva);
    for (d = 0; d < 128 && (descriptors[d].dll_name || descriptors[d].iat); d++) {
        DelayDescriptor *descriptor = &descriptors[d];
        const char *dll = (const char *)(uintptr_t)delay_pointer(base, descriptor->attributes, descriptor->dll_name);
        int use_captured = captured_base && _stricmp(dll, captured_dll) == 0;
        HMODULE module = use_captured ? (HMODULE)(uintptr_t)captured_base : LoadLibraryA(dll);
        uint64_t iat = delay_pointer(base, descriptor->attributes, descriptor->iat);
        uint64_t names = delay_pointer(base, descriptor->attributes, descriptor->int_table);
        int i;
        if (!module) {
            fprintf(stderr, "  delay import %s load failed %lu\n", dll, GetLastError());
            failed++;
            continue;
        }
        if (descriptor->module_handle) {
            write_pointer(delay_pointer(base, descriptor->attributes, descriptor->module_handle),
                (uint64_t)(uintptr_t)module);
        }
        for (i = 0; i < 10000; i++) {
            uint64_t thunk = *(uint64_t *)(uintptr_t)(names + i * 8);
            FARPROC proc = NULL;
            const char *name = NULL;
            if (!thunk) break;
            if (thunk & IMAGE_ORDINAL_FLAG64) {
                uint16_t ordinal = (uint16_t)(thunk & 0xFFFF);
                proc = use_captured ? (FARPROC)(uintptr_t)find_captured_export(captured_base, NULL, ordinal)
                    : GetProcAddress(module, (LPCSTR)(uintptr_t)ordinal);
            } else {
                IMAGE_IMPORT_BY_NAME *import_name = (IMAGE_IMPORT_BY_NAME *)(uintptr_t)
                    delay_pointer(base, descriptor->attributes, thunk);
                name = (const char *)import_name->Name;
                proc = use_captured ? (FARPROC)(uintptr_t)find_captured_export(captured_base, name, 0)
                    : GetProcAddress(module, name);
            }
            if (!proc || !write_pointer(iat + i * 8, (uint64_t)(uintptr_t)proc)) {
                if (failed++ < 20) fprintf(stderr, "  delay import resolve failed %s!%s\n", dll, name ? name : "ordinal");
                continue;
            }
            total++;
        }
    }
    fprintf(stderr, "  delay imports resolved %d failed %d at 0x%llx\n", total, failed,
        (unsigned long long)base);
    return failed == 0;
}

static void resolve_configured_delay_imports(const char *checkpoint_dir)
{
    char path[MAX_PATH];
    char buffer[4096];
    HANDLE file;
    DWORD got = 0;
    _snprintf(path, sizeof(path), "%s\\delay_import_bases.txt", checkpoint_dir);
    file = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return;
    ReadFile(file, buffer, sizeof(buffer) - 1, &got, NULL);
    buffer[got] = 0;
    CloseHandle(file);
    char *line = strtok(buffer, "\r\n");
    while (line) {
        char *mapping = line;
        while (*mapping && *mapping != ' ' && *mapping != '\t') mapping++;
        if (*mapping) {
            char *equals;
            *mapping++ = 0;
            equals = strchr(mapping, '=');
            if (equals) {
                *equals++ = 0;
                resolve_delay_imports_at(strtoull(line, NULL, 0), mapping, strtoull(equals, NULL, 0));
            }
        } else {
            resolve_delay_imports_at(strtoull(line, NULL, 0), NULL, 0);
        }
        line = strtok(NULL, "\r\n");
    }
}

static int compare_regions(const void *a, const void *b)
{
    const Region *ra = (const Region *)a;
    const Region *rb = (const Region *)b;
    return ra->base < rb->base ? -1 : ra->base > rb->base ? 1 : 0;
}

static uint64_t captured_teb_offset(const char *ckpt_dir, unsigned long tid)
{
    char path[MAX_PATH];
    HANDLE f;
    DWORD size, got = 0, k;
    unsigned char *table;
    uint64_t result = 0xFFFFFFFFFFFFFFFFULL;
    _snprintf(path, sizeof(path), "%s\\tebs.bin", ckpt_dir);
    f = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return result;
    size = GetFileSize(f, NULL);
    table = (unsigned char *)malloc(size);
    if (!table || !ReadFile(f, table, size, &got, NULL)) {
        CloseHandle(f);
        free(table);
        return result;
    }
    CloseHandle(f);
    for (k = 0; k + 12 <= got; k += 12) {
        uint32_t entry_tid;
        uint64_t entry_offset;
        memcpy(&entry_tid, table + k, 4);
        memcpy(&entry_offset, table + k + 4, 8);
        if (entry_tid == tid) {
            result = entry_offset;
            break;
        }
    }
    free(table);
    return result;
}

static void sample_restored_threads(HANDLE *threads, unsigned long *ids, unsigned count)
{
    unsigned i;
    for (i = 0; i < count; i++) {
        CONTEXT ctx;
        uint64_t stack[6] = { 0 };
        SIZE_T got = 0;
        if (SuspendThread(threads[i]) == (DWORD)-1) continue;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(threads[i], &ctx)) {
            ReadProcessMemory(GetCurrentProcess(), (LPCVOID)(uintptr_t)ctx.Rsp,
                stack, sizeof(stack), &got);
            fprintf(stderr,
                "  sample original-tid %lu rip 0x%llx rsp 0x%llx stack 0x%llx 0x%llx 0x%llx 0x%llx\n",
                ids[i], (unsigned long long)ctx.Rip, (unsigned long long)ctx.Rsp,
                (unsigned long long)stack[0], (unsigned long long)stack[1],
                (unsigned long long)stack[2], (unsigned long long)stack[3]);
        }
        ResumeThread(threads[i]);
    }
}

int main(int argc, char **argv)
{
    char path[MAX_PATH];
    HANDLE f;
    HANDLE source_process = NULL;
    setvbuf(stderr, NULL, _IONBF, 0);
    if (argc < 2) { fprintf(stderr, "usage: restore.exe <ckpt-dir> [source-pid]\n"); return 2; }
    if (argc >= 3) {
        source_process = OpenProcess(PROCESS_DUP_HANDLE, FALSE, strtoul(argv[2], NULL, 0));
        if (!source_process) { fprintf(stderr, "source OpenProcess failed %lu\n", GetLastError()); return 1; }
    }
    _snprintf(path, sizeof(path), "%s\\manifest.bin", argv[1]);
    f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { fprintf(stderr, "no manifest\n"); return 1; }
    uint32_t magic, count;
    DWORD rd;
    ReadFile(f, &magic, 4, &rd, NULL);
    ReadFile(f, &count, 4, &rd, NULL);
    Region *regions = malloc(count * sizeof(Region));
    ReadFile(f, regions, count * sizeof(Region), &rd, NULL);
    CloseHandle(f);
    _snprintf(path, sizeof(path), "%s\\memory.bin", argv[1]);
    HANDLE mem = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (mem == INVALID_HANDLE_VALUE) { fprintf(stderr, "no memory.bin\n"); return 1; }
    fprintf(stderr, "restore: %u regions\n", count);
    uint32_t i;
    unsigned mapped = 0, failed = 0, protect_failed = 0;
    qsort(regions, count, sizeof(Region), compare_regions);
    {
        uint64_t largest = 0;
        for (i = 0; i < count; i++) {
            if (regions[i].type == MEM_IMAGE && (regions[i].protect & 0xFF) == PAGE_EXECUTE_READ &&
                regions[i].size > largest) {
                largest = regions[i].size;
                g_game_code_start = regions[i].base;
                g_game_code_end = regions[i].base + regions[i].size;
            }
        }
        {
            char image_path[MAX_PATH];
            char image_info[128];
            HANDLE image_file;
            DWORD image_got = 0;
            unsigned long long image_base, image_size;
            _snprintf(image_path, sizeof(image_path), "%s\\image.txt", argv[1]);
            image_file = CreateFileA(image_path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (image_file != INVALID_HANDLE_VALUE) {
                ReadFile(image_file, image_info, sizeof(image_info) - 1, &image_got, NULL);
                image_info[image_got] = 0;
                CloseHandle(image_file);
                if (sscanf(image_info, "%llx %llx", &image_base, &image_size) == 2) {
                    g_game_code_start = image_base;
                    g_game_code_end = image_base + image_size;
                }
            }
        }
        fprintf(stderr, "restore: executable image 0x%llx..0x%llx\n",
            (unsigned long long)g_game_code_start, (unsigned long long)g_game_code_end);
    }
    i = 0;
    while (i < count) {
        uint64_t span_base = regions[i].base & ~0xFFFFULL;
        uint64_t span_end = (regions[i].base + regions[i].size + 0xFFFFULL) & ~0xFFFFULL;
        uint32_t j = i + 1;
        while (j < count) {
            uint64_t next_base = regions[j].base & ~0xFFFFULL;
            uint64_t next_end;
            if (next_base >= span_end) break;
            next_end = (regions[j].base + regions[j].size + 0xFFFFULL) & ~0xFFFFULL;
            if (next_end > span_end) span_end = next_end;
            j++;
        }
        {
            void *p = VirtualAlloc((void *)(uintptr_t)span_base, (size_t)(span_end - span_base),
                MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            uint32_t k;
            if (!p) {
                if (failed < 20) fprintf(stderr, "  map FAIL 0x%llx span 0x%llx regions %u err %lu\n",
                    (unsigned long long)span_base, (unsigned long long)(span_end - span_base), j - i, GetLastError());
                failed += j - i;
                i = j;
                continue;
            }
            for (k = i; k < j; k++) {
                Region *r = &regions[k];
                LARGE_INTEGER off;
                DWORD oldp, got = 0;
                void *dst = (void *)(uintptr_t)r->base;
                off.QuadPart = r->file_offset;
                SetFilePointerEx(mem, off, NULL, FILE_BEGIN);
                if (!ReadFile(mem, dst, r->bytes, &got, NULL) || got != r->bytes) {
                    fprintf(stderr, "  read FAIL base 0x%llx expected %u got %lu err %lu\n",
                        (unsigned long long)r->base, r->bytes, got, GetLastError());
                    failed++;
                    continue;
                }
                if (!VirtualProtect(dst, r->size, prot_from_ckpt(r->protect), &oldp) && protect_failed++ < 20) {
                    fprintf(stderr, "  protect FAIL base 0x%llx size 0x%llx protect 0x%x err %lu\n",
                        (unsigned long long)r->base, (unsigned long long)r->size, r->protect, GetLastError());
                }
                mapped++;
            }
        }
        i = j;
    }
    CloseHandle(mem);
    fprintf(stderr, "restore: mapped %u regions, %u failed\n", mapped, failed);
    /* whitelist: only threads carrying real game frames (the rest are
     * ntdll-wait workers that just crash the restore). */
    unsigned long whitelist[64];
    int whitelist_count = 0;
    {
        char wpath[MAX_PATH];
        _snprintf(wpath, sizeof(wpath), "%s\\restore_threads.txt", argv[1]);
        HANDLE wf = CreateFileA(wpath, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (wf != INVALID_HANDLE_VALUE) {
            char wbuf[4096];
            DWORD wr = 0;
            ReadFile(wf, wbuf, sizeof(wbuf) - 1, &wr, NULL);
            wbuf[wr] = 0;
            CloseHandle(wf);
            char *tok = strtok(wbuf, "\r\n");
            while (tok && whitelist_count < 64) {
                whitelist[whitelist_count++] = strtoul(tok, NULL, 10);
                tok = strtok(NULL, "\r\n");
            }
        }
    }
    fprintf(stderr, "restore: whitelist %d entries\n", whitelist_count);
    unsigned long skip_list[64];
    int skip_count = 0;
    {
        char spath[MAX_PATH];
        _snprintf(spath, sizeof(spath), "%s\\skip_threads.txt", argv[1]);
        HANDLE sf = CreateFileA(spath, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (sf != INVALID_HANDLE_VALUE) {
            char sbuf[4096];
            DWORD sr = 0;
            ReadFile(sf, sbuf, sizeof(sbuf) - 1, &sr, NULL);
            sbuf[sr] = 0;
            CloseHandle(sf);
            char *tok = strtok(sbuf, "\r\n");
            while (tok && skip_count < 64) {
                skip_list[skip_count++] = strtoul(tok, NULL, 10);
                tok = strtok(NULL, "\r\n");
            }
        }
    }
    /* thread restore */
    LoadLibraryW(L"user32.dll");
    preload_checkpoint_dlls(argv[1]);
    resolve_configured_delay_imports(argv[1]);
    _snprintf(path, sizeof(path), "%s\\threads", argv[1]);
    WIN32_FIND_DATAA fd;
    HANDLE find = FindFirstFileA(strcat(path, "\\*.ctx"), &fd);
    unsigned tcount = 0;
    HANDLE restored_threads[64];
    unsigned long restored_ids[64];
    if (find != INVALID_HANDLE_VALUE) {
        do {
            unsigned long tid_num = (unsigned long)atoi(fd.cFileName);
            int wl, ok = 0;
            int gui_thread = 0;
            uint64_t teb_off;
            char ctxpath[MAX_PATH];
            for (wl = 0; wl < whitelist_count; wl++) if (whitelist[wl] == tid_num) ok = 1;
            if (!ok) continue;
            for (wl = 0; wl < skip_count; wl++) if (skip_list[wl] == tid_num) {
                fprintf(stderr, "  skip thread %s: checkpoint skip list\n", fd.cFileName);
                ok = 0;
            }
            if (!ok) continue;
            teb_off = captured_teb_offset(argv[1], tid_num);
            if (teb_off == 0xFFFFFFFFFFFFFFFFULL) {
                fprintf(stderr, "  skip thread %s: no captured TEB\n", fd.cFileName);
                continue;
            }
            _snprintf(ctxpath, sizeof(ctxpath), "%s\\threads\\%s", argv[1], fd.cFileName);
            HANDLE cf = CreateFileA(ctxpath, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (cf == INVALID_HANDLE_VALUE) continue;
            unsigned char ctxbuf[0x1000];
            DWORD got = 0;
            ReadFile(cf, ctxbuf, sizeof(ctxbuf), &got, NULL);
            CloseHandle(cf);
            CONTEXT *ctx = (CONTEXT *)ctxbuf;
            DWORD tid = 0;
            uint64_t wait_multiple_rip = (uint64_t)(uintptr_t)GetProcAddress(
                GetModuleHandleW(L"ntdll.dll"), "NtWaitForMultipleObjects") + 0x14;
            uint64_t wait_single_rip = (uint64_t)(uintptr_t)GetProcAddress(
                GetModuleHandleW(L"ntdll.dll"), "NtWaitForSingleObject") + 0x14;
            uint64_t gui_message_rip = (uint64_t)(uintptr_t)GetProcAddress(
                GetModuleHandleW(L"win32u.dll"), "NtUserGetMessage") + 0x14;
            uint64_t alert_wait_rip = (uint64_t)(uintptr_t)GetProcAddress(
                GetModuleHandleW(L"ntdll.dll"), "NtWaitForAlertByThreadId") + 0x14;
            if (ctx->Rip == alert_wait_rip) {
                fprintf(stderr, "  skip thread %s: captured threadpool alert wait\n", fd.cFileName);
                continue;
            }
            if (ctx->Rip == gui_message_rip) {
                if (!resume_gui_message_wait(ctx)) {
                    fprintf(stderr, "  skip thread %s: unrecognized GUI message frame\n", fd.cFileName);
                    continue;
                }
                gui_thread = 1;
            }
            if (ctx->Rip == wait_single_rip && !resume_wait_single_at_game(ctx)) {
                fprintf(stderr, "  skip thread %s: unrecognized single-wait frame\n", fd.cFileName);
                continue;
            }
            if (ctx->Rip == wait_multiple_rip) {
                int repaired = source_process ? repair_multi_handle_group(source_process, ctx) : 0;
                if (repaired != 1) {
                    fprintf(stderr, "  skip thread %s: unrepaired multi-handle wait\n", fd.cFileName);
                    continue;
                }
                if (!resume_wait_multiple_at_game(ctx)) {
                    fprintf(stderr, "  skip thread %s: unrecognized host wait frame\n", fd.cFileName);
                    continue;
                }
            }
            if (address_in_module(ctx->Rip, L"win32u.dll")) {
                fprintf(stderr, "  skip thread %s: captured win32u wait\n", fd.cFileName);
                continue;
            }
            ThreadStart *start = (ThreadStart *)malloc(sizeof(ThreadStart));
            HANDLE mf;
            char mpath[MAX_PATH];
            LARGE_INTEGER off;
            DWORD old_teb_got = 0;
            if (!start) continue;
            start->gui_thread = gui_thread;
            memcpy(&start->ctx, ctx, sizeof(CONTEXT));
            _snprintf(mpath, sizeof(mpath), "%s\\memory.bin", argv[1]);
            mf = CreateFileA(mpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (mf == INVALID_HANDLE_VALUE) { free(start); continue; }
            off.QuadPart = teb_off;
            SetFilePointerEx(mf, off, NULL, FILE_BEGIN);
            ReadFile(mf, start->teb, 0x1000, &old_teb_got, NULL);
            CloseHandle(mf);
            if (old_teb_got != 0x1000) { free(start); continue; }
            fprintf(stderr, "  restoring thread %s rip 0x%llx\n", fd.cFileName, (unsigned long long)ctx->Rip);
            HANDLE th = CreateThread(NULL, 0, restored_thread_entry, start, CREATE_SUSPENDED, &tid);
            if (!th) {
                fprintf(stderr, "  thread create for ctx %s failed %lu\n", fd.cFileName, GetLastError());
                free(start);
                continue;
            }
            fprintf(stderr, "  prepared tid %lu\n", (unsigned long)tid);
            restored_threads[tcount] = th;
            restored_ids[tcount] = tid_num;
            tcount++;
        } while (FindNextFileA(find, &fd));
        FindClose(find);
    }
    {
        uint32_t ridx;
        replace_render_device(argv[1]);
        for (ridx = 0; ridx < count; ridx++) {
            Region *r = &regions[ridx];
            DWORD oldp;
            if (r->base < g_game_code_start || r->base >= g_game_code_end) continue;
            if (!VirtualProtect((LPVOID)(uintptr_t)r->base, r->size, prot_from_ckpt(r->protect), &oldp) && protect_failed++ < 20) {
                fprintf(stderr, "  final protect FAIL base 0x%llx size 0x%llx protect 0x%x err %lu\n",
                    (unsigned long long)r->base, (unsigned long long)r->size, r->protect, GetLastError());
            }
        }
        for (ridx = 0; ridx < tcount; ridx++) ResumeThread(restored_threads[ridx]);
    }
    fprintf(stderr, "restore: %u threads resumed\n", tcount);
    Sleep(5000);
    sample_restored_threads(restored_threads, restored_ids, tcount);
    Sleep(55000);
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}
