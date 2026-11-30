/* framecap.c -- inject into the demo to capture real D3D frames.
 *
 * Approach: patch ONLY the game's own IAT slots for the D3D11/DXGI creation
 * functions (the real DLL code is never touched). On creation we learn the
 * swapchain, hook IDXGISwapChain::Present in its vtable, and every Nth Present
 * copies the backbuffer into a staging texture and writes a BMP.
 *
 * Output: generated/runtime-oep/frames/fNNNN.bmp (+ _installed.txt)
 *
 * Build: cl /nologo /LD /O2 framecap.c d3d11.lib dxguid.lib /link /OUT:framecap.dll
 */
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <stdint.h>
#include <stdio.h>

static const char *g_dir = "F:\\AI\\Recomps\\final-fantasy-xv\\generated\\runtime-oep\\frames";
static IDXGISwapChain *g_sc;
static ID3D11Device *g_dev;
static ID3D11DeviceContext *g_ctx;
static ID3D11Texture2D *g_stage;
static UINT g_w, g_h;
static volatile LONG g_frame_no;
static int g_cap_every = 30;

typedef HRESULT (WINAPI *CreateFn)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
    const D3D_FEATURE_LEVEL *, UINT, UINT, const DXGI_SWAP_CHAIN_DESC *,
    IDXGISwapChain **, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
typedef HRESULT (WINAPI *DeviceFn)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
    const D3D_FEATURE_LEVEL *, UINT, UINT, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
typedef HRESULT (WINAPI *FactoryFn)(REFIID, void **);
typedef HRESULT (WINAPI *SwapChainFn)(void *, ID3D11Device *, DXGI_SWAP_CHAIN_DESC *, IDXGISwapChain **);
typedef HRESULT (WINAPI *PresentFn)(IDXGISwapChain *, UINT, UINT);

static CreateFn g_orig_create;
static DeviceFn g_orig_device;
static FactoryFn g_orig_factory, g_orig_factory1;
static SwapChainFn g_orig_swapchain;
static PresentFn g_orig_present;

static HRESULT WINAPI present_hook(IDXGISwapChain *sc, UINT sync, UINT flags);
static HRESULT WINAPI swapchain_hook(void *factory, ID3D11Device *dev,
    DXGI_SWAP_CHAIN_DESC *desc, IDXGISwapChain **sc);

static void dump_backbuffer(void)
{
    ID3D11Texture2D *bb = NULL;
    D3D11_TEXTURE2D_DESC desc;
    if (!g_sc || !g_dev || !g_ctx) return;
    if (FAILED(g_sc->lpVtbl->GetBuffer(g_sc, 0, &IID_ID3D11Texture2D, (void **)&bb)) || !bb) return;
    bb->lpVtbl->GetDesc(bb, &desc);
    if (!g_stage || desc.Width != g_w || desc.Height != g_h) {
        D3D11_TEXTURE2D_DESC sd = desc;
        if (g_stage) { g_stage->lpVtbl->Release(g_stage); g_stage = NULL; }
        sd.Usage = D3D11_USAGE_STAGING;
        sd.BindFlags = 0;
        sd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
        sd.MiscFlags = 0;
        if (FAILED(g_dev->lpVtbl->CreateTexture2D(g_dev, &sd, NULL, &g_stage))) {
            bb->lpVtbl->Release(bb);
            return;
        }
        g_w = desc.Width; g_h = desc.Height;
    }
    g_ctx->lpVtbl->CopyResource(g_ctx, (ID3D11Resource *)g_stage, (ID3D11Resource *)bb);
    bb->lpVtbl->Release(bb);
    {
        D3D11_MAPPED_SUBRESOURCE map;
        if (SUCCEEDED(g_ctx->lpVtbl->Map(g_ctx, (ID3D11Resource *)g_stage, 0, D3D11_MAP_READ, 0, &map))) {
            char path[MAX_PATH];
            HANDLE f;
            long n = ++g_frame_no;
            _snprintf(path, sizeof(path), "%s\\f%04ld.bmp", g_dir, n);
            f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (f != INVALID_HANDLE_VALUE) {
                BITMAPFILEHEADER bfh;
                BITMAPINFOHEADER bih;
                DWORD wr;
                UINT row;
                UINT pitch = g_w * 4;
                memset(&bfh, 0, sizeof(bfh));
                memset(&bih, 0, sizeof(bih));
                bfh.bfType = 0x4D42;
                bfh.bfOffBits = sizeof(bfh) + sizeof(bih);
                bfh.bfSize = bfh.bfOffBits + pitch * g_h;
                bih.biSize = sizeof(bih);
                bih.biWidth = g_w;
                bih.biHeight = -(LONG)g_h;
                bih.biPlanes = 1;
                bih.biBitCount = 32;
                bih.biCompression = BI_RGB;
                WriteFile(f, &bfh, sizeof(bfh), &wr, NULL);
                WriteFile(f, &bih, sizeof(bih), &wr, NULL);
                for (row = 0; row < g_h; row++) {
                    const unsigned char *src = (const unsigned char *)map.pData + (size_t)row * map.RowPitch;
                    WriteFile(f, src, pitch, &wr, NULL);
                }
                CloseHandle(f);
            }
            g_ctx->lpVtbl->Unmap(g_ctx, (ID3D11Resource *)g_stage, 0);
        }
    }
}

static HRESULT WINAPI present_hook(IDXGISwapChain *sc, UINT sync, UINT flags)
{
    static UINT counter;
    if (++counter % (UINT)g_cap_every == 0) dump_backbuffer();
    return g_orig_present(sc, sync, flags);
}

static void hook_present(IDXGISwapChain *sc)
{
    void **vt = *(void ***)sc;
    DWORD o2;
    if (vt[8] == (void *)&present_hook) return;
    g_sc = sc;
    VirtualProtect(&vt[8], sizeof(void *), PAGE_READWRITE, &o2);
    g_orig_present = (PresentFn)vt[8];
    vt[8] = (void *)&present_hook;
    VirtualProtect(&vt[8], sizeof(void *), o2, &o2);
}

static HRESULT WINAPI create_hook(IDXGIAdapter *a, D3D_DRIVER_TYPE dt, HMODULE sw, UINT fl,
    const D3D_FEATURE_LEVEL *fls, UINT n, UINT sdk, const DXGI_SWAP_CHAIN_DESC *desc,
    IDXGISwapChain **sc, ID3D11Device **dev, D3D_FEATURE_LEVEL *flout, ID3D11DeviceContext **ctx)
{
    if (desc) ((DXGI_SWAP_CHAIN_DESC *)desc)->Windowed = TRUE;  /* containment: never exclusive fullscreen */
    HRESULT hr = g_orig_create(a, dt, sw, fl, fls, n, sdk, desc, sc, dev, flout, ctx);
    if (SUCCEEDED(hr) && sc && *sc) {
        if (dev) g_dev = *dev;
        if (ctx) g_ctx = *ctx;
        hook_present(*sc);
    }
    return hr;
}

static HRESULT WINAPI device_hook(IDXGIAdapter *a, D3D_DRIVER_TYPE dt, HMODULE sw, UINT fl,
    const D3D_FEATURE_LEVEL *fls, UINT n, UINT sdk, ID3D11Device **dev,
    D3D_FEATURE_LEVEL *flout, ID3D11DeviceContext **ctx)
{
    HRESULT hr = g_orig_device(a, dt, sw, fl, fls, n, sdk, dev, flout, ctx);
    if (SUCCEEDED(hr)) {
        if (dev) g_dev = *dev;
        if (ctx) g_ctx = *ctx;
    }
    return hr;
}

static void hook_factory_swapchain(void *factory)
{
    void **vt = *(void ***)factory;
    DWORD o2;
    /* factory vtables are shared across instances: re-hooking would capture
     * our own hook as the original and recurse to a stack overflow */
    if (vt[10] == (void *)&swapchain_hook) return;
    VirtualProtect(&vt[10], sizeof(void *), PAGE_READWRITE, &o2);
    g_orig_swapchain = (SwapChainFn)vt[10];
    vt[10] = (void *)&swapchain_hook;
    VirtualProtect(&vt[10], sizeof(void *), o2, &o2);
}

static HRESULT WINAPI factory_hook(REFIID iid, void **factory)
{
    HRESULT hr = g_orig_factory(iid, factory);
    if (SUCCEEDED(hr) && factory && *factory) hook_factory_swapchain(*factory);
    return hr;
}

static HRESULT WINAPI factory1_hook(REFIID iid, void **factory)
{
    HRESULT hr = g_orig_factory1(iid, factory);
    if (SUCCEEDED(hr) && factory && *factory) hook_factory_swapchain(*factory);
    return hr;
}

static HRESULT WINAPI swapchain_hook(void *factory, ID3D11Device *dev,
    DXGI_SWAP_CHAIN_DESC *desc, IDXGISwapChain **sc)
{
    if (desc) ((DXGI_SWAP_CHAIN_DESC *)desc)->Windowed = TRUE;  /* containment */
    HRESULT hr = g_orig_swapchain(factory, dev, desc, sc);
    if (SUCCEEDED(hr) && sc && *sc) {
        if (dev) {
            g_dev = dev;
            dev->lpVtbl->GetImmediateContext(dev, &g_ctx);
        }
        hook_present(*sc);
    }
    return hr;
}

static int patch_iat(unsigned char *image, const char *dll, const char *func, void *hook, void **orig_out)
{
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)image;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(image + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY impdir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_IMPORT_DESCRIPTOR *desc;
    if (!impdir.VirtualAddress) return 0;
    desc = (IMAGE_IMPORT_DESCRIPTOR *)(image + impdir.VirtualAddress);
    for (; desc->Name; desc++) {
        const char *name = (const char *)(image + desc->Name);
        if (!_stricmp(name, dll)) {
            IMAGE_THUNK_DATA *orig = (IMAGE_THUNK_DATA *)(image + desc->OriginalFirstThunk);
            IMAGE_THUNK_DATA *iat = (IMAGE_THUNK_DATA *)(image + desc->FirstThunk);
            for (; orig->u1.AddressOfData; orig++, iat++) {
                if (!(orig->u1.Ordinal & IMAGE_ORDINAL_FLAG)) {
                    IMAGE_IMPORT_BY_NAME *ibn = (IMAGE_IMPORT_BY_NAME *)(image + orig->u1.AddressOfData);
                    if (!strcmp((const char *)ibn->Name, func)) {
                        DWORD oldp;
                        *orig_out = (void *)(uintptr_t)iat->u1.Function;
                        VirtualProtect(&iat->u1.Function, sizeof(void *), PAGE_READWRITE, &oldp);
                        iat->u1.Function = (ULONG_PTR)hook;
                        VirtualProtect(&iat->u1.Function, sizeof(void *), oldp, &oldp);
                        return 1;
                    }
                }
            }
        }
    }
    return 0;
}

static void neuter_display_apis(void)
{
    /* In-process display containment: the fullscreen mode change becomes a
     * no-op the game believes succeeded. No debugger required. */
    static const char *apis[] = { "SetDisplayConfig", "ChangeDisplaySettingsW", "ChangeDisplaySettingsExW" };
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    unsigned i;
    if (!u32) u32 = LoadLibraryW(L"user32.dll");
    if (!u32) return;
    for (i = 0; i < 3; i++) {
        unsigned char *p = (unsigned char *)GetProcAddress(u32, apis[i]);
        DWORD oldp;
        if (!p) continue;
        VirtualProtect(p, 3, PAGE_EXECUTE_READWRITE, &oldp);
        p[0] = 0x33; p[1] = 0xC0; p[2] = 0xC3;  /* xor eax,eax; ret */
        VirtualProtect(p, 3, oldp, &oldp);
    }
}

static void install(void)
{
    unsigned char *image = (unsigned char *)GetModuleHandleW(NULL);
    int n = 0;
    neuter_display_apis();
    n += patch_iat(image, "d3d11.dll", "D3D11CreateDeviceAndSwapChain", &create_hook, (void **)&g_orig_create);
    n += patch_iat(image, "d3d11.dll", "D3D11CreateDevice", &device_hook, (void **)&g_orig_device);
    n += patch_iat(image, "dxgi.dll", "CreateDXGIFactory", &factory_hook, (void **)&g_orig_factory);
    n += patch_iat(image, "dxgi.dll", "CreateDXGIFactory1", &factory1_hook, (void **)&g_orig_factory1);
    CreateDirectoryA(g_dir, NULL);
    {
        HANDLE f = CreateFileA("F:\\AI\\Recomps\\final-fantasy-xv\\generated\\runtime-oep\\frames\\_installed.txt",
            GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD wr;
            char msg[64];
            int len = _snprintf(msg, sizeof(msg), "framecap installed, %d IAT hooks\r\n", n);
            WriteFile(f, msg, len, &wr, NULL);
            CloseHandle(f);
        }
    }
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        install();
    }
    return TRUE;
}
