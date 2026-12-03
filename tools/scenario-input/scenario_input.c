#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static DWORD g_pid;
static HWND g_windows[64];
static int g_window_count;

static BOOL CALLBACK find_window(HWND window, LPARAM unused)
{
    DWORD pid;
    (void)unused;
    GetWindowThreadProcessId(window, &pid);
    if (pid == g_pid && GetWindow(window, GW_OWNER) == NULL && g_window_count < 64)
        g_windows[g_window_count++] = window;
    return TRUE;
}

static HWND select_window(void)
{
    int i, fallback = -1;
    g_window_count = 0;
    EnumWindows(find_window, 0);
    for (i = 0; i < g_window_count; i++) {
        char title[256];
        if (!IsWindowVisible(g_windows[i])) continue;
        if (fallback < 0) fallback = i;
        if (GetWindowTextA(g_windows[i], title, sizeof(title)) > 0) return g_windows[i];
    }
    return fallback >= 0 ? g_windows[fallback] : NULL;
}

static int post_key(HWND window, unsigned key, unsigned hold_ms)
{
    LPARAM scan = (LPARAM)MapVirtualKeyA(key, MAPVK_VK_TO_VSC);
    if (!PostMessageW(window, WM_KEYDOWN, key, 1 | (scan << 16))) return 0;
    if (hold_ms) Sleep(hold_ms);
    return PostMessageW(window, WM_KEYUP, key, 1 | (scan << 16) | 0xC0000000) != 0;
}

int main(int argc, char **argv)
{
    FILE *script;
    char line[256];
    HWND window;
    unsigned long line_number = 0;
    if (argc != 3) {
        fprintf(stderr, "usage: scenario_input.exe <pid> <script-file>\n");
        return 2;
    }
    g_pid = strtoul(argv[1], NULL, 0);
    SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
    window = select_window();
    if (!window) {
        fprintf(stderr, "no top-level window found for pid %lu\n", (unsigned long)g_pid);
        return 1;
    }
    script = fopen(argv[2], "r");
    if (!script) return 1;
    fprintf(stderr, "scenario target pid %lu window 0x%p\n", (unsigned long)g_pid, (void *)window);
    while (fgets(line, sizeof(line), script)) {
        char command[32];
        unsigned value, hold = 50;
        line_number++;
        if (line[0] == '#' || line[0] == '\r' || line[0] == '\n') continue;
        if (sscanf(line, "%31s", command) != 1) continue;
        if (strcmp(command, "wait") == 0 && sscanf(line, "%*s %u", &value) == 1) {
            Sleep(value);
        } else if (strcmp(command, "key") == 0 && sscanf(line, "%*s %i %u", &value, &hold) >= 1) {
            fprintf(stderr, "line %lu key 0x%x hold %u\n", line_number, value, hold);
            if (!post_key(window, value, hold)) {
                fprintf(stderr, "PostMessage failed %lu\n", GetLastError());
                fclose(script);
                return 1;
            }
        } else {
            fprintf(stderr, "invalid script line %lu\n", line_number);
            fclose(script);
            return 1;
        }
    }
    fclose(script);
    return 0;
}
