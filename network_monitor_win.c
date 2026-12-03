#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <iptypes.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <winhttp.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "winhttp.lib")

#define MAX_PROCESS_NAME 260
#define MAX_PROCESS_PATH 260
#define MAX_IPS 32
#define MAX_WEBHOOK_URL 1024
#define POLL_INTERVAL_MS 200   // 轮询 TCP 连接表的时间间隔（毫秒）
#define SUMMARY_INTERVAL_MS_DEFAULT 30000 // 默认聚合告警/输出间隔（毫秒）
#define PRINT_INTERVAL_MS 5000    // 全局模式界面刷新时间间隔（毫秒）
#define MAX_SEEN_IPS 1024      // 记录历史出现过的远程IP数量上限

typedef struct {
    DWORD parentPID;
    char name[MAX_PROCESS_NAME];
    char path[MAX_PROCESS_PATH];
} ProcessInfo;

typedef struct {
    BOOL valid;
    BOOL is_udp;                 // TRUE = UDP 命中
    int  proto;                  // 0=TCP 1=UDP 2=ICMP
    DWORD pid;
    char name[MAX_PROCESS_NAME];
    char path[MAX_PROCESS_PATH];
    char local_ip[16];
    unsigned short local_port;
    char remote_ip[16];
    unsigned short remote_port;
    SYSTEMTIME time;
} LastConnectionInfo;

// 全局模式下记录首见连接详情（TCP/UDP 共用同一张表、同一套打印格式）
// 去重键：TCP = 目的 IP；UDP(抓包) = 目的 IP:端口；UDP(端点表) = 本地端点 + PID
typedef struct {
    BOOL used;
    int proto;                        // 0 = TCP, 1 = UDP
    char local_ip[INET_ADDRSTRLEN];   // 源地址
    unsigned short local_port;        // 源端口
    char remote_ip[INET_ADDRSTRLEN];  // 目的地址；空串表示未知（免抓包时的 UDP）
    unsigned short remote_port;       // 目的端口
    DWORD pid;
    int   pid_known;                  // 进程名/路径是否已成功解析
    char name[MAX_PROCESS_NAME];
    char path[MAX_PROCESS_PATH];
    unsigned long pkts;               // 命中次数/包数
    DWORD first_tick;
    DWORD last_tick;
} ConnRow;

// 前置声明（行写入器与进程解析互相引用）
void GetProcessInfo(DWORD pid, ProcessInfo* info);
void GetProcessInfoCached(DWORD pid, char* name, size_t nsz, char* path, size_t psz);
static void AddOrUpdateRow(int proto,
                           const char* local_ip, unsigned short local_port,
                           const char* remote_ip, unsigned short remote_port,
                           DWORD pid);
static void PrintConnectionTable(void);
static DWORD LookupPidForEndpoint(const char* local_ip, unsigned short port);
static void HandleTcp443Sni(const unsigned char* payload, int len,
                            const char* local_ip, unsigned short local_port,
                            const char* remote_ip, unsigned short remote_port);


// 将消息转义为 JSON 安全字符串
void EscapeJsonString(const char* input, char* output, size_t out_size) {
    size_t out_idx = 0;
    for (const char* p = input; *p && out_idx + 6 < out_size; ++p) {
        unsigned char c = (unsigned char)*p;
        switch (c) {
            case '\"':
                output[out_idx++] = '\\';
                output[out_idx++] = '\"';
                break;
            case '\\':
                output[out_idx++] = '\\';
                output[out_idx++] = '\\';
                break;
            case '\b':
                output[out_idx++] = '\\';
                output[out_idx++] = 'b';
                break;
            case '\f':
                output[out_idx++] = '\\';
                output[out_idx++] = 'f';
                break;
            case '\n':
                output[out_idx++] = '\\';
                output[out_idx++] = 'n';
                break;
            case '\r':
                output[out_idx++] = '\\';
                output[out_idx++] = 'r';
                break;
            case '\t':
                output[out_idx++] = '\\';
                output[out_idx++] = 't';
                break;
            default:
                if (c < 0x20) {
                    int written = snprintf(output + out_idx, out_size - out_idx, "\\u%04x", c);
                    if (written < 0 || (size_t)written >= out_size - out_idx) {
                        output[out_idx] = '\0';
                        return;
                    }
                    out_idx += (size_t)written;
                } else {
                    output[out_idx++] = (char)c;
                }
                break;
        }
    }
    output[out_idx] = '\0';
}

// 全局变量
char g_webhook_url[MAX_WEBHOOK_URL] = {0};
LastConnectionInfo g_last_connection = {0};
DWORD g_last_summary_tick = 0;
DWORD g_match_count_30s = 0;
ConnRow g_rows[MAX_SEEN_IPS] = {0};          // TCP + UDP 统一行表
CRITICAL_SECTION g_rows_cs;
int g_rows_cs_inited = 0;
CRITICAL_SECTION g_extra_cs;                 // 域名 SNI 扩展 IP 集合锁
int g_extra_cs_inited = 0;
DWORD g_print_interval_ms = PRINT_INTERVAL_MS; // -a 秒 覆盖
BOOL g_hide_listen_endpoints = FALSE;        // --no-listen：隐藏 0.0.0.0 监听端点
DWORD g_notify_interval_ms = SUMMARY_INTERVAL_MS_DEFAULT;   /* -s：汇总通知间隔 */

// 设置控制台编码为 UTF-8
void SetupConsole() {
    // 设置控制台代码页为 UTF-8
    SetConsoleOutputCP(65001);
    
    // 获取标准输出句柄
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == INVALID_HANDLE_VALUE) {
        return;
    }

    // 设置控制台字体
    CONSOLE_FONT_INFOEX cfi;
    cfi.cbSize = sizeof(cfi);
    cfi.nFont = 0;
    cfi.dwFontSize.X = 0;
    cfi.dwFontSize.Y = 16;
    cfi.FontFamily = FF_DONTCARE;
    cfi.FontWeight = FW_NORMAL;
    wcscpy(cfi.FaceName, L"Consolas");
    SetCurrentConsoleFontEx(hOut, FALSE, &cfi);

    // 设置控制台模式
    DWORD dwMode = 0;
    GetConsoleMode(hOut, &dwMode);
    dwMode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    SetConsoleMode(hOut, dwMode);
}

// 获取父进程ID
DWORD GetParentProcessId(DWORD pid) {
    DWORD parentPID = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe32;
        pe32.dwSize = sizeof(pe32);
        if (Process32FirstW(snapshot, &pe32)) {
            do {
                if (pe32.th32ProcessID == pid) {
                    parentPID = pe32.th32ParentProcessID;
                    break;
                }
            } while (Process32NextW(snapshot, &pe32));
        }
        CloseHandle(snapshot);
    }
    return parentPID;
}

/* 设备路径（\Device\HarddiskVolume3\...）转 DOS 路径（C:\...） */
static BOOL DevicePathToDosPath(const WCHAR* dev, WCHAR* out, DWORD out_chars) {
    WCHAR drive[3] = L"A:";
    if (!dev || !out || out_chars < 8) return FALSE;
    for (WCHAR c = L'A'; c <= L'Z'; c++) {
        WCHAR dos_name[MAX_PATH];
        drive[0] = c;
        if (QueryDosDeviceW(drive, dos_name, MAX_PATH) == 0) continue;
        size_t n = wcslen(dos_name);
        if (n > 0 && wcsncmp(dev, dos_name, n) == 0) {
            wcsncpy(out, drive, out_chars - 1);
            out[out_chars - 1] = L'\0';
            wcsncat(out, dev + n, out_chars - wcslen(out) - 1);
            return TRUE;
        }
    }
    return FALSE;
}

static void Utf8FromWide(const WCHAR* w, char* out, size_t out_size) {
    if (!out || out_size == 0) return;
    out[0] = '\0';
    if (!w) return;
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)out_size, NULL, NULL) <= 0) {
        out[0] = '\0';
    }
    out[out_size - 1] = '\0';
}

/* 兜底：句柄打不开（受保护进程/低权限）时，用 Toolhelp 快照拿 exe 名与模块全路径 */
static void GetProcessInfoByToolhelp(DWORD pid, ProcessInfo* info) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe;
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == pid) {
                    char nbuf[MAX_PROCESS_NAME * 2];
                    Utf8FromWide(pe.szExeFile, nbuf, sizeof(nbuf));
                    if (nbuf[0]) {
                        strncpy(info->name, nbuf, MAX_PROCESS_NAME - 1);
                        info->name[MAX_PROCESS_NAME - 1] = '\0';
                    }
                    if (info->parentPID == 0) info->parentPID = pe.th32ParentProcessID;
                    break;
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    if (pid == 4 && strcmp(info->name, "未知进程") == 0) {
        strncpy(info->name, "System", MAX_PROCESS_NAME - 1);
        info->name[MAX_PROCESS_NAME - 1] = '\0';
    }

    HANDLE msnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (msnap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me;
        me.dwSize = sizeof(me);
        if (Module32FirstW(msnap, &me)) {
            char pbuf[1024];
            Utf8FromWide(me.szExePath, pbuf, sizeof(pbuf));
            if (pbuf[0]) {
                strncpy(info->path, pbuf, MAX_PROCESS_PATH - 1);
                info->path[MAX_PROCESS_PATH - 1] = '\0';
            }
        }
        CloseHandle(msnap);
    }
}

// 获取进程信息（包括父进程）
void GetProcessInfo(DWORD pid, ProcessInfo* info) {
    if (!info) return;

    // 初始化结构体
    info->parentPID = 0;
    strncpy(info->name, "未知进程", MAX_PROCESS_NAME - 1);
    info->name[MAX_PROCESS_NAME - 1] = '\0';
    strncpy(info->path, "无法获取路径", MAX_PROCESS_PATH - 1);
    info->path[MAX_PROCESS_PATH - 1] = '\0';

    if (pid == 0) {
        strncpy(info->name, "System Idle Process", MAX_PROCESS_NAME - 1);
        info->name[MAX_PROCESS_NAME - 1] = '\0';
        strncpy(info->path, "(系统空闲进程)", MAX_PROCESS_PATH - 1);
        info->path[MAX_PROCESS_PATH - 1] = '\0';
        return;
    }

    info->parentPID = GetParentProcessId(pid);

    // 优先用最小权限查询：受保护/低权限进程也能拿到名字与路径
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProcess == NULL) {
        hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    }

    BOOL got_path = FALSE;
    WCHAR wpath[MAX_PATH * 2];
    wpath[0] = L'\0';

    if (hProcess != NULL) {
        DWORD size = (DWORD)(sizeof(wpath) / sizeof(wpath[0]));
        if (QueryFullProcessImageNameW(hProcess, 0, wpath, &size)) {
            got_path = TRUE;
        } else {
            WCHAR dev[MAX_PATH];
            if (GetProcessImageFileNameW(hProcess, dev, MAX_PATH) > 0) {
                if (!DevicePathToDosPath(dev, wpath, MAX_PATH * 2)) {
                    wcsncpy(wpath, dev, MAX_PATH * 2 - 1);
                    wpath[MAX_PATH * 2 - 1] = L'\0';
                }
                got_path = TRUE;
            }
        }
        CloseHandle(hProcess);
    }

    if (!got_path) {
        GetProcessInfoByToolhelp(pid, info);
        return;
    }

    char ubuf[1024];
    Utf8FromWide(wpath, ubuf, sizeof(ubuf));
    if (ubuf[0]) {
        strncpy(info->path, ubuf, MAX_PROCESS_PATH - 1);
        info->path[MAX_PROCESS_PATH - 1] = '\0';
    }

    // 名称取路径 basename
    const WCHAR* base = wcsrchr(wpath, L'\\');
    base = base ? base + 1 : wpath;
    char nbuf[MAX_PROCESS_NAME * 2];
    Utf8FromWide(base, nbuf, sizeof(nbuf));
    if (nbuf[0]) {
        strncpy(info->name, nbuf, MAX_PROCESS_NAME - 1);
        info->name[MAX_PROCESS_NAME - 1] = '\0';
    }
}

/* ---------------- 进程信息缓存：避免高频 OpenProcess ---------------- */
#define PROC_CACHE_SIZE 512
typedef struct {
    DWORD pid;
    DWORD tick;
    char name[MAX_PROCESS_NAME];
    char path[MAX_PROCESS_PATH];
} ProcCacheEnt;

static ProcCacheEnt g_proc_cache[PROC_CACHE_SIZE];
static int g_proc_cache_next = 0;
CRITICAL_SECTION g_cache_cs;
static int g_cache_cs_inited = 0;

void GetProcessInfoCached(DWORD pid, char* name, size_t nsz, char* path, size_t psz) {
    if (name && nsz) name[0] = '\0';
    if (path && psz) path[0] = '\0';
    if (pid == 0) return;

    DWORD now = GetTickCount();
    if (g_cache_cs_inited) EnterCriticalSection(&g_cache_cs);
    for (int i = 0; i < PROC_CACHE_SIZE; i++) {
        if (g_proc_cache[i].pid == pid && (now - g_proc_cache[i].tick) < 30000) {
            if (name && nsz) {
                strncpy(name, g_proc_cache[i].name, nsz - 1);
                name[nsz - 1] = '\0';
            }
            if (path && psz) {
                strncpy(path, g_proc_cache[i].path, psz - 1);
                path[psz - 1] = '\0';
            }
            if (g_cache_cs_inited) LeaveCriticalSection(&g_cache_cs);
            return;
        }
    }
    if (g_cache_cs_inited) LeaveCriticalSection(&g_cache_cs);

    ProcessInfo pi;
    memset(&pi, 0, sizeof(pi));
    GetProcessInfo(pid, &pi);

    if (name && nsz) {
        strncpy(name, pi.name, nsz - 1);
        name[nsz - 1] = '\0';
    }
    if (path && psz) {
        strncpy(path, pi.path, psz - 1);
        path[psz - 1] = '\0';
    }

    if (g_cache_cs_inited) EnterCriticalSection(&g_cache_cs);
    ProcCacheEnt* e = &g_proc_cache[g_proc_cache_next];
    g_proc_cache_next = (g_proc_cache_next + 1) % PROC_CACHE_SIZE;
    e->pid = pid;
    e->tick = now;
    strncpy(e->name, pi.name, MAX_PROCESS_NAME - 1);
    e->name[MAX_PROCESS_NAME - 1] = '\0';
    strncpy(e->path, pi.path, MAX_PROCESS_PATH - 1);
    e->path[MAX_PROCESS_PATH - 1] = '\0';
    if (g_cache_cs_inited) LeaveCriticalSection(&g_cache_cs);
}

/* ---------------- 统一行表（TCP / UDP 同一格式） ---------------- */
static void InitRowTable(void) {
    if (!g_rows_cs_inited) {
        InitializeCriticalSection(&g_rows_cs);
        g_rows_cs_inited = 1;
    }
    if (!g_cache_cs_inited) {
        InitializeCriticalSection(&g_cache_cs);
        g_cache_cs_inited = 1;
    }
    if (!g_extra_cs_inited) {
        InitializeCriticalSection(&g_extra_cs);
        g_extra_cs_inited = 1;
    }
}

static const char* ProtoLabel(int proto) {
    return proto == 1 ? "UDP" : (proto == 2 ? "ICMP" : "TCP");
}

static void RowFormatEndpoint(const char* ip, unsigned short port, char* out, size_t n) {
    if (!ip || ip[0] == '\0') snprintf(out, n, "*:*");
    else snprintf(out, n, "%s:%u", ip, (unsigned)port);
}

static void AddOrUpdateRow(int proto,
                           const char* local_ip, unsigned short local_port,
                           const char* remote_ip, unsigned short remote_port,
                           DWORD pid) {
    if (!g_rows_cs_inited) return;
    if (!local_ip) local_ip = "";
    if (!remote_ip) remote_ip = "";

    DWORD now = GetTickCount();

    char name[MAX_PROCESS_NAME] = {0};
    char path[MAX_PROCESS_PATH] = {0};
    int resolved = 0;
    if (pid != 0) {
        GetProcessInfoCached(pid, name, sizeof(name), path, sizeof(path));
        if (name[0] && strcmp(name, "未知进程") != 0) resolved = 1;
    }

    EnterCriticalSection(&g_rows_cs);
    int idx = -1;
    for (int i = 0; i < MAX_SEEN_IPS; i++) {
        ConnRow* r = &g_rows[i];
        if (!r->used || r->proto != proto) continue;
        if (proto == 1) {
            if (remote_ip[0] != '\0') {
                // 抓包得到的真实五元组：按「目的 IP:端口」去重
                if (strcmp(r->remote_ip, remote_ip) == 0 && r->remote_port == remote_port) {
                    idx = i;
                    break;
                }
            } else {
                // 端点表：按「本地端点 + PID」去重
                if (strcmp(r->local_ip, local_ip) == 0 &&
                    r->local_port == local_port &&
                    r->pid == pid) {
                    idx = i;
                    break;
                }
            }
        } else {
            // TCP：保持「按目的 IP 去重」的既有行为
            if (strcmp(r->remote_ip, remote_ip) == 0) {
                idx = i;
                break;
            }
        }
    }

    if (idx < 0) {
        for (int i = 0; i < MAX_SEEN_IPS; i++) {
            if (!g_rows[i].used) { idx = i; break; }
        }
        if (idx < 0) {
            // 表满：淘汰最久未更新的行（LRU），保证长时间监控不停摆
            DWORD oldest = 0xFFFFFFFFu;
            int lru = 0;
            for (int i = 0; i < MAX_SEEN_IPS; i++) {
                if (g_rows[i].last_tick < oldest) { oldest = g_rows[i].last_tick; lru = i; }
            }
            idx = lru;
        }
        if (idx >= 0) {
            ConnRow* r = &g_rows[idx];
            memset(r, 0, sizeof(*r));
            r->used = TRUE;
            r->proto = proto;
            strncpy(r->local_ip, local_ip, INET_ADDRSTRLEN - 1);
            r->local_port = local_port;
            strncpy(r->remote_ip, remote_ip, INET_ADDRSTRLEN - 1);
            r->remote_port = remote_port;
            r->pid = pid;
            r->pid_known = resolved;
            if (resolved) {
                strncpy(r->name, name, MAX_PROCESS_NAME - 1);
                strncpy(r->path, path, MAX_PROCESS_PATH - 1);
            } else {
                strncpy(r->name, "未知进程", MAX_PROCESS_NAME - 1);
                strncpy(r->path, "无法获取路径", MAX_PROCESS_PATH - 1);
            }
            r->pkts = 1;
            r->first_tick = now;
            r->last_tick = now;
        }
    } else {
        ConnRow* r = &g_rows[idx];
        r->pkts++;
        r->last_tick = now;
        if (r->pid == 0 && pid != 0) r->pid = pid;  // 迟到归因：补上 PID
        if (r->remote_ip[0] == '\0' && remote_ip[0] != '\0') {
            // 端点行在拿到真实对端后升级为五元组行
            strncpy(r->remote_ip, remote_ip, INET_ADDRSTRLEN - 1);
            r->remote_port = remote_port;
        }
        if (!r->pid_known && resolved) {
            strncpy(r->name, name, MAX_PROCESS_NAME - 1);
            strncpy(r->path, path, MAX_PROCESS_PATH - 1);
            r->pid_known = 1;
        }
    }
    LeaveCriticalSection(&g_rows_cs);
}

/* 统一打印：协议 源地址:端口 -> 目的地址:端口  PID  进程名称  进程路径 */
static void PrintConnectionTable(void) {
    if (!g_rows_cs_inited) return;
    EnterCriticalSection(&g_rows_cs);
    printf("协议 源地址:端口                  -> 目的地址:端口                PID      进程名称                   进程路径\n");
    printf("----------------------------------------------------------------------------------------------------------------\n");
    for (int i = 0; i < MAX_SEEN_IPS; i++) {
        ConnRow* r = &g_rows[i];
        if (!r->used) continue;

        // 迟到的 UDP 归因：短命 socket 首次抓到时 PID 还没落到端点表，这里按最新端点表再补一次
        if (r->proto == 1 && !r->pid_known) {
            DWORD pid = LookupPidForEndpoint(r->local_ip, r->local_port);
            if (pid != 0) {
                char name[MAX_PROCESS_NAME] = {0};
                char path[MAX_PROCESS_PATH] = {0};
                GetProcessInfoCached(pid, name, sizeof(name), path, sizeof(path));
                if (name[0] && strcmp(name, "未知进程") != 0) {
                    r->pid = pid;
                    strncpy(r->name, name, MAX_PROCESS_NAME - 1);
                    strncpy(r->path, path, MAX_PROCESS_PATH - 1);
                    r->pid_known = 1;
                }
            }
        }

        char src[64], dst[64];
        if (r->proto == 2) {
            snprintf(src, sizeof(src), "%s", r->local_ip[0] ? r->local_ip : "*");
            snprintf(dst, sizeof(dst), "%s", r->remote_ip[0] ? r->remote_ip : "*");
        } else {
            RowFormatEndpoint(r->local_ip, r->local_port, src, sizeof(src));
            RowFormatEndpoint(r->remote_ip, r->remote_port, dst, sizeof(dst));
        }
        printf("%-4s %-28s -> %-30s %-8lu %-26s %s\n",
               ProtoLabel(r->proto),
               src, dst,
               (unsigned long)r->pid,
               r->name,
               r->path);
    }
    LeaveCriticalSection(&g_rows_cs);
}


// 打印进程树信息
void PrintProcessTreeInfo(ProcessInfo* info, DWORD pid) {
    printf("进程ID: %lu\n", pid);
    printf("进程名称: %s\n", info->name);
    printf("进程路径: %s\n", info->path);
    
    if (info->parentPID != 0) {
        ProcessInfo parentInfo;
        GetProcessInfo(info->parentPID, &parentInfo);
        printf("父进程ID: %lu\n", info->parentPID);
        printf("父进程名称: %s\n", parentInfo.name);
        printf("父进程路径: %s\n", parentInfo.path);
    }
}

// 检查管理员权限
BOOL IsElevated() {
    BOOL fRet = FALSE;
    HANDLE hToken = NULL;

    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION elevation;
        DWORD cbSize = sizeof(TOKEN_ELEVATION);
        if (GetTokenInformation(hToken, TokenElevation, &elevation, sizeof(elevation), &cbSize)) {
            fRet = elevation.TokenIsElevated;
        }
    }

    if (hToken) {
        CloseHandle(hToken);
    }
    return fRet;
}

// 发送飞书通知
void SendFeishuNotification(const char* message) {
    if (strlen(g_webhook_url) == 0) {
        return;
    }

    char escaped[12288];
    EscapeJsonString(message, escaped, sizeof(escaped));

    // 解析 URL
    URL_COMPONENTS urlComp = {0};
    WCHAR host[256] = {0};
    WCHAR path[1024] = {0};
    
    urlComp.dwStructSize = sizeof(urlComp);
    urlComp.lpszHostName = host;
    urlComp.dwHostNameLength = sizeof(host) / sizeof(WCHAR);
    urlComp.lpszUrlPath = path;
    urlComp.dwUrlPathLength = sizeof(path) / sizeof(WCHAR);

    // 转换 URL 到宽字符
    int size_needed = MultiByteToWideChar(CP_UTF8, 0, g_webhook_url, -1, NULL, 0);
    WCHAR* wurl = (WCHAR*)malloc(size_needed * sizeof(WCHAR));
    MultiByteToWideChar(CP_UTF8, 0, g_webhook_url, -1, wurl, size_needed);

    if (!WinHttpCrackUrl(wurl, 0, 0, &urlComp)) {
        free(wurl);
        return;
    }
    free(wurl);

    // 创建会话
    HINTERNET hSession = WinHttpOpen(L"Network Monitor",
                                   WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                   WINHTTP_NO_PROXY_NAME,
                                   WINHTTP_NO_PROXY_BYPASS,
                                   0);
    if (!hSession) return;

    // 连接到服务器
    HINTERNET hConnect = WinHttpConnect(hSession,
                                      host,
                                      urlComp.nPort,
                                      0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        return;
    }

    // 创建请求
    HINTERNET hRequest = WinHttpOpenRequest(hConnect,
                                          L"POST",
                                          path,
                                          NULL,
                                          WINHTTP_NO_REFERER,
                                          WINHTTP_DEFAULT_ACCEPT_TYPES,
                                          WINHTTP_FLAG_SECURE);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return;
    }

    // 构建 JSON 数据（缓冲区需容纳转义后的整条消息，避免截断产生非法 JSON）
    char json[16384];
    snprintf(json, sizeof(json),
             "{\"msg_type\":\"text\",\"content\":{\"text\":\"%s\"}}",
             escaped);

    // 发送请求
    BOOL result = WinHttpSendRequest(hRequest,
                                   L"Content-Type: application/json\r\n",
                                   -1,
                                   json,
                                   strlen(json),
                                   strlen(json),
                                   0);
    if (result && WinHttpReceiveResponse(hRequest, NULL)) {
        // 获取状态码
        DWORD status_code = 0, status_size = sizeof(status_code);
        if (WinHttpQueryHeaders(hRequest,
                                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX,
                                &status_code,
                                &status_size,
                                WINHTTP_NO_HEADER_INDEX)) {
            // 读取响应体（用于错误排查）
            DWORD dwSize = 0;
            DWORD dwDownloaded = 0;
            char* buffer = NULL;
            if (WinHttpQueryDataAvailable(hRequest, &dwSize) && dwSize > 0) {
                buffer = (char*)malloc(dwSize + 1);
                if (buffer &&
                    WinHttpReadData(hRequest, (LPVOID)buffer, dwSize, &dwDownloaded) &&
                    dwDownloaded > 0) {
                    buffer[dwDownloaded] = '\0';
                }
            }

            if (status_code != 200) {
                printf("发送飞书通知失败: HTTP %lu, 响应: %s\n",
                       status_code,
                       buffer ? buffer : "(空响应)");
            }
            if (buffer) free(buffer);
        }
    } else {
        printf("发送飞书通知失败: WinHTTP 请求错误\n");
    }

    // 清理
    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
}

/* =====================================================================
 * 飞书推送限流：按「远端 IP」窗口去重 + 计数
 * 规则：同一远端 IP 在窗口（默认 60 秒，-n 可调）内只推送一次；
 *       窗口内后续命中不推送，只累加计数，窗口到期后的下一次命中
 *       会把「累计命中 N 次」一并带出，既不刷屏也不丢事件。
 * 说明：汇总通知（-s）是另一条通道，不受本窗口影响。
 * ===================================================================== */
#define MAX_NOTIFY_KEYS 256
#define NOTIFY_WINDOW_MS_DEFAULT 60000

typedef struct {
    int used;
    char ip[INET_ADDRSTRLEN];
    DWORD window_start;      // 0 = 该 IP 首次出现，未开窗
    unsigned long hits;      // 本窗口内命中次数（含被抑制的）
    unsigned long sent;      // 该 IP 累计推送次数
} NotifyKey;

static NotifyKey g_notify_keys[MAX_NOTIFY_KEYS];
static DWORD g_notify_window_ms = NOTIFY_WINDOW_MS_DEFAULT;
static unsigned long g_notify_suppressed = 0;   // 被限流抑制的总次数

/* 返回 TRUE = 本次应当推送；*window_hits 输出本窗口累计命中次数 */
static BOOL NotifyGate(const char* remote_ip, unsigned long* window_hits, unsigned long* sent_total) {
    DWORD now = GetTickCount();
    if (window_hits) *window_hits = 0;
    if (sent_total) *sent_total = 0;
    if (!remote_ip || !remote_ip[0]) return TRUE;   // 无对端信息：不拦

    NotifyKey* k = NULL;
    for (int i = 0; i < MAX_NOTIFY_KEYS; i++) {
        if (g_notify_keys[i].used && strcmp(g_notify_keys[i].ip, remote_ip) == 0) {
            k = &g_notify_keys[i];
            break;
        }
    }
    if (!k) {
        for (int i = 0; i < MAX_NOTIFY_KEYS; i++) {
            if (!g_notify_keys[i].used) { k = &g_notify_keys[i]; break; }
        }
        if (!k) {
            // 表满：淘汰窗口最早的那个
            DWORD oldest = 0xFFFFFFFFu;
            int victim = 0;
            for (int i = 0; i < MAX_NOTIFY_KEYS; i++) {
                if (g_notify_keys[i].window_start < oldest) {
                    oldest = g_notify_keys[i].window_start;
                    victim = i;
                }
            }
            k = &g_notify_keys[victim];
        }
        memset(k, 0, sizeof(*k));
        k->used = 1;
        strncpy(k->ip, remote_ip, INET_ADDRSTRLEN - 1);
        k->window_start = 0;   // 首次出现：立即开窗并推送
    }

    k->hits++;
    if (k->window_start == 0 || (now - k->window_start) >= g_notify_window_ms) {
        if (window_hits) *window_hits = k->hits;
        k->window_start = now;
        k->hits = 0;
        k->sent++;
        if (sent_total) *sent_total = k->sent;
        return TRUE;
    }

    g_notify_suppressed++;
    if (window_hits) *window_hits = k->hits;
    if (sent_total) *sent_total = k->sent;
    return FALSE;
}

// 解析域名获取多个 IPv4 地址（最多 MAX_IPS 个）
BOOL ResolveDomainMulti(const char* domain, char ips[][INET_ADDRSTRLEN], int* ip_count) {
    struct addrinfo hints = {0}, *result;
    hints.ai_family = AF_INET; // 只获取 IPv4 地址
    hints.ai_socktype = SOCK_STREAM;

    *ip_count = 0;

    int ret = getaddrinfo(domain, NULL, &hints, &result);
    if (ret != 0) {
        return FALSE;
    }

    // 获取所有 IPv4 地址，去重后写入数组
    for (struct addrinfo* ptr = result; ptr != NULL; ptr = ptr->ai_next) {
        if (ptr->ai_family == AF_INET) {
            struct sockaddr_in* addr = (struct sockaddr_in*)ptr->ai_addr;
            char ip_buf[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &(addr->sin_addr), ip_buf, INET_ADDRSTRLEN);

            // 去重检查
            BOOL exists = FALSE;
            for (int i = 0; i < *ip_count; i++) {
                if (strcmp(ips[i], ip_buf) == 0) {
                    exists = TRUE;
                    break;
                }
            }
            if (!exists && *ip_count < MAX_IPS) {
                strncpy(ips[*ip_count], ip_buf, INET_ADDRSTRLEN - 1);
                ips[*ip_count][INET_ADDRSTRLEN - 1] = '\0';
                (*ip_count)++;
            }
        }
    }

    freeaddrinfo(result);
    return *ip_count > 0;
}

// 原先的单 IP 解析函数，保留作为回退手段
BOOL ResolveDomain(const char* domain, char* ip_out) {
    char tmp_ips[MAX_IPS][INET_ADDRSTRLEN] = {0};
    int count = 0;
    if (!ResolveDomainMulti(domain, tmp_ips, &count)) {
        return FALSE;
    }
    // 兼容老逻辑：只取第一个 IP
    strncpy(ip_out, tmp_ips[0], INET_ADDRSTRLEN - 1);
    ip_out[INET_ADDRSTRLEN - 1] = '\0';
    return TRUE;
}

// 检查IP地址格式是否有效
BOOL is_valid_ip(const char* ip) {
    struct sockaddr_in sa;
    return inet_pton(AF_INET, ip, &(sa.sin_addr)) == 1;
}

// 检查是否为通配符IP格式（如 115.*.*.134 或 115.*.*.*）
BOOL is_wildcard_ip(const char* pattern) {
    if (!pattern) return FALSE;

    int part_count = 0;
    BOOL has_wildcard = FALSE;
    const char* p = pattern;

    while (*p && part_count < 4) {
        if (*p == '*') {
            has_wildcard = TRUE;
            p++;
            if (*p == '.' || *p == '\0') {
                part_count++;
                if (*p == '.') p++;
            } else {
                return FALSE;
            }
        } else if (*p >= '0' && *p <= '9') {
            int num = 0;
            while (*p >= '0' && *p <= '9') {
                num = num * 10 + (*p - '0');
                if (num > 255) return FALSE;
                p++;
            }
            part_count++;
            if (*p == '.') {
                p++;
            } else if (*p != '\0') {
                return FALSE;
            }
        } else {
            return FALSE;
        }
    }

    return (part_count == 4 && has_wildcard);
}

// 检查IP是否匹配通配符模式
BOOL match_wildcard_ip(const char* pattern, const char* ip) {
    if (!pattern || !ip || !is_valid_ip(ip)) return FALSE;

    char pattern_parts[4][4] = { {0} };
    char ip_parts[4][4] = { {0} };

    // 解析模式
    int pattern_idx = 0, part_idx = 0;
    for (const char* p = pattern; *p && pattern_idx < 4; p++) {
        if (*p == '*') {
            pattern_parts[pattern_idx][0] = '*';
            pattern_parts[pattern_idx][1] = '\0';
            pattern_idx++;
            if (*(p + 1) == '.') p++;
        } else if (*p >= '0' && *p <= '9') {
            part_idx = 0;
            while (*p >= '0' && *p <= '9' && part_idx < 3) {
                pattern_parts[pattern_idx][part_idx++] = *p++;
            }
            pattern_parts[pattern_idx][part_idx] = '\0';
            pattern_idx++;
            if (*p == '.') continue;
        } else if (*p == '.') {
            continue;
        }
    }

    // 解析IP
    int ip_idx = 0;
    part_idx = 0;
    for (const char* p = ip; *p && ip_idx < 4; p++) {
        if (*p >= '0' && *p <= '9') {
            part_idx = 0;
            while (*p >= '0' && *p <= '9' && part_idx < 3) {
                ip_parts[ip_idx][part_idx++] = *p++;
            }
            ip_parts[ip_idx][part_idx] = '\0';
            ip_idx++;
            if (*p == '.') continue;
        } else if (*p == '.') {
            continue;
        }
    }

    if (pattern_idx != 4 || ip_idx != 4) return FALSE;

    // 匹配每个部分
    for (int i = 0; i < 4; i++) {
        if (pattern_parts[i][0] != '*' && strcmp(pattern_parts[i], ip_parts[i]) != 0) {
            return FALSE;
        }
    }

    return TRUE;
}

// 检查是否为公网IP
BOOL is_public_ip(const char* ip) {
    struct in_addr addr;
    if (inet_pton(AF_INET, ip, &addr) != 1) {
        return FALSE;
    }
    
    unsigned long ip_long = ntohl(addr.s_addr);
    
    // 检查私有IP范围
    if ((ip_long >= 0x0A000000 && ip_long <= 0x0AFFFFFF) ||  // 10.0.0.0/8
        (ip_long >= 0xAC100000 && ip_long <= 0xAC1FFFFF) ||  // 172.16.0.0/12
        (ip_long >= 0xC0A80000 && ip_long <= 0xC0A8FFFF) ||  // 192.168.0.0/16
        (ip_long >= 0x7F000000 && ip_long <= 0x7FFFFFFF)) {  // 127.0.0.0/8
        return FALSE;
    }
    
    return TRUE;
}

// 行表写入统一由 AddOrUpdateRow() 完成（TCP/UDP 共用同一张表与同一套打印格式）


// 将TCP状态码转换为字符串
const char* TcpStateToString(DWORD state) {
    switch (state) {
        case MIB_TCP_STATE_CLOSED:      return "CLOSED";
        case MIB_TCP_STATE_LISTEN:      return "LISTEN";
        case MIB_TCP_STATE_SYN_SENT:    return "SYN_SENT";
        case MIB_TCP_STATE_SYN_RCVD:    return "SYN_RCVD";
        case MIB_TCP_STATE_ESTAB:       return "ESTABLISHED";
        case MIB_TCP_STATE_FIN_WAIT1:   return "FIN_WAIT1";
        case MIB_TCP_STATE_FIN_WAIT2:   return "FIN_WAIT2";
        case MIB_TCP_STATE_CLOSE_WAIT:  return "CLOSE_WAIT";
        case MIB_TCP_STATE_CLOSING:     return "CLOSING";
        case MIB_TCP_STATE_LAST_ACK:    return "LAST_ACK";
        case MIB_TCP_STATE_TIME_WAIT:   return "TIME_WAIT";
        case MIB_TCP_STATE_DELETE_TCB:  return "DELETE_TCB";
        default:                        return "UNKNOWN";
    }
}

// 实时统计本机所有IPv4连接状态（全局模式，无 -t/-d）
void PrintAllIPv4Connections() {
    PMIB_TCPTABLE2 pTcpTable = NULL;
    DWORD dwSize = 0;
    DWORD dwRetVal = 0;

    // 获取TCP连接表所需大小
    dwRetVal = GetTcpTable2(NULL, &dwSize, TRUE);
    if (dwRetVal == ERROR_INSUFFICIENT_BUFFER) {
        pTcpTable = (PMIB_TCPTABLE2)malloc(dwSize);
        if (pTcpTable == NULL) {
            return;
        }
    } else {
        return;
    }

    // 获取TCP连接表
    dwRetVal = GetTcpTable2(pTcpTable, &dwSize, TRUE);
    if (dwRetVal != NO_ERROR) {
        free(pTcpTable);
        return;
    }

    for (DWORD i = 0; i < pTcpTable->dwNumEntries; i++) {
        struct in_addr IpAddr;
        char local_ip[16];
        char remote_ip[16];

        // 本地地址
        IpAddr.S_un.S_addr = pTcpTable->table[i].dwLocalAddr;
        strcpy(local_ip, inet_ntoa(IpAddr));

        // 远程地址
        IpAddr.S_un.S_addr = pTcpTable->table[i].dwRemoteAddr;
        strcpy(remote_ip, inet_ntoa(IpAddr));

        // 过滤无效/本地环回地址
        if (strcmp(remote_ip, "0.0.0.0") == 0 || strcmp(remote_ip, "127.0.0.1") == 0) {
            continue;
        }

        DWORD pid = pTcpTable->table[i].dwOwningPid;

        // 统一入表：进程名/路径由 AddOrUpdateRow 内部按需解析（带缓存，避免每轮 OpenProcess）
        AddOrUpdateRow(0,
                       local_ip,
                       ntohs((u_short)pTcpTable->table[i].dwLocalPort),
                       remote_ip,
                       ntohs((u_short)pTcpTable->table[i].dwRemotePort),
                       pid);
    }

    free(pTcpTable);
}

// 枚举本机所有 UDP 端点（无抓包时的回退路径）
// 说明：Windows UDP 表只有本地地址/端口与所属 PID，没有对端地址；
//       这里仍按统一格式入表，目的地址显示 *:*，但 PID/进程名/进程路径一定可解析。
void PrintAllUdpEndpoints() {
    PMIB_UDPTABLE_OWNER_PID pUdpTable = NULL;
    DWORD dwSize = 0;
    DWORD dwRetVal = 0;

    dwRetVal = GetExtendedUdpTable(NULL, &dwSize, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (dwRetVal == ERROR_INSUFFICIENT_BUFFER) {
        pUdpTable = (PMIB_UDPTABLE_OWNER_PID)malloc(dwSize);
        if (pUdpTable == NULL) {
            return;
        }
    } else {
        return;
    }

    dwRetVal = GetExtendedUdpTable(pUdpTable, &dwSize, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (dwRetVal != NO_ERROR) {
        free(pUdpTable);
        return;
    }

    for (DWORD i = 0; i < pUdpTable->dwNumEntries; i++) {
        struct in_addr IpAddr;
        char local_ip[16];

        IpAddr.S_un.S_addr = pUdpTable->table[i].dwLocalAddr;
        strcpy(local_ip, inet_ntoa(IpAddr));

        DWORD pid = pUdpTable->table[i].dwOwningPid;
        if (pid == 0) continue;                                        // 跳过 System Idle
        if (g_hide_listen_endpoints && strcmp(local_ip, "0.0.0.0") == 0) continue;

        // 统一入表：目的地址未知，显示 *:*；PID 直接来自 UDP 表，无需猜测
        AddOrUpdateRow(1,
                       local_ip,
                       ntohs((u_short)pUdpTable->table[i].dwLocalPort),
                       "",
                       0,
                       pid);
    }

    free(pUdpTable);
}

/* =====================================================================
 * UDP 抓包监控（Npcap / wpcap.dll 动态加载）
 * 目的：连接表拿不到 UDP 对端，改用抓包解析真实 IP 头，得到完整五元组。
 * 动态加载：编译时不依赖 Npcap SDK，运行时需安装 Npcap。
 * 归因：抓包只能拿到包，进程归属靠「本地 IP:端口 -> PID」索引（UDP 端点表，100ms 刷新）。
 * 去重：按「目的 IP + 目的端口」逐行（每个 IP:端口 单独一行）。
 * ===================================================================== */
#define PCAP_ERRBUF_SIZE 256
#define MAX_PORT_MAP 8192
#define MAX_LOCAL_IPS 64
#define PORT_MAP_REFRESH_MS 100

typedef struct pcap_if_s {
    struct pcap_if_s *next;
    char *name;
    char *description;
    void *addresses;
    unsigned int flags;
} pcap_if_t;

typedef struct { unsigned int bf_len; void *bf_insns; } bpf_program_t;

typedef struct {
    struct { long tv_sec; long tv_usec; } ts;
    unsigned int caplen;
    unsigned int len;
} pcap_pkthdr_t;

/* wpcap.dll 函数指针 */
static HMODULE g_wpcap = NULL;
static int  (*g_pcap_findalldevs)(pcap_if_t**, char*) = NULL;
static void (*g_pcap_freealldevs)(pcap_if_t*) = NULL;
static void*(*g_pcap_open_live)(const char*, int, int, int, char*) = NULL;
static int  (*g_pcap_compile)(void*, bpf_program_t*, const char*, int, unsigned int) = NULL;
static int  (*g_pcap_setfilter)(void*, bpf_program_t*) = NULL;
static int  (*g_pcap_next_ex)(void*, pcap_pkthdr_t**, const unsigned char**) = NULL;
static int  (*g_pcap_datalink)(void*) = NULL;
static void (*g_pcap_close)(void*) = NULL;
static void (*g_pcap_freecode)(bpf_program_t*) = NULL;

/* 本地 UDP 端点 -> PID 索引（含 IPv6/双栈表，端口相同的双栈 socket 也能归因） */
typedef struct {
    char ip[16];              /* 本地地址；"0.0.0.0" = 通配绑定，"*" = 来自 udp6 表 */
    unsigned short port;
    DWORD pid;
} UdpSockEnt;

typedef struct {
    void* handle;
    int linktype;
} CapCtx;

static UdpSockEnt g_port_map[MAX_PORT_MAP];
static int g_port_map_cnt = 0;
static char g_local_ips[MAX_LOCAL_IPS][16];
static int g_local_ip_cnt = 0;
static CRITICAL_SECTION g_portmap_cs;
static int g_portmap_cs_inited = 0;
static volatile LONG g_capture_running = 0;
static int g_capture_enabled = 0;

static void CollectLocalIPv4(void) {
    if (g_portmap_cs_inited) EnterCriticalSection(&g_portmap_cs);
    g_local_ip_cnt = 0;
    ULONG size = 15000;
    IP_ADAPTER_ADDRESSES* addrs = (IP_ADAPTER_ADDRESSES*)malloc(size);
    if (!addrs) {
        if (g_portmap_cs_inited) LeaveCriticalSection(&g_portmap_cs);
        return;
    }
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG ret = GetAdaptersAddresses(AF_INET, flags, NULL, addrs, &size);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        free(addrs);
        addrs = (IP_ADAPTER_ADDRESSES*)malloc(size);
        if (!addrs) {
            if (g_portmap_cs_inited) LeaveCriticalSection(&g_portmap_cs);
            return;
        }
        ret = GetAdaptersAddresses(AF_INET, flags, NULL, addrs, &size);
    }
    if (ret == NO_ERROR) {
        for (IP_ADAPTER_ADDRESSES* a = addrs; a && g_local_ip_cnt < MAX_LOCAL_IPS; a = a->Next) {
            for (IP_ADAPTER_UNICAST_ADDRESS* u = a->FirstUnicastAddress; u; u = u->Next) {
                struct sockaddr_in* sa = (struct sockaddr_in*)u->Address.lpSockaddr;
                if (sa && sa->sin_family == AF_INET) {
                    char buf[16];
                    inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof(buf));
                    strncpy(g_local_ips[g_local_ip_cnt], buf, 15);
                    g_local_ips[g_local_ip_cnt][15] = '\0';
                    g_local_ip_cnt++;
                    if (g_local_ip_cnt >= MAX_LOCAL_IPS) break;
                }
            }
        }
    }
    free(addrs);
    if (g_portmap_cs_inited) LeaveCriticalSection(&g_portmap_cs);
}

static int IsLocalIPString(const char* ip) {
    int found = 0;
    if (g_portmap_cs_inited) EnterCriticalSection(&g_portmap_cs);
    for (int i = 0; i < g_local_ip_cnt; i++) {
        if (strcmp(g_local_ips[i], ip) == 0) { found = 1; break; }
    }
    if (g_portmap_cs_inited) LeaveCriticalSection(&g_portmap_cs);
    return found;
}

static int IsNoisePeer(const char* ip) {
    unsigned int a, b, c, d;
    if (sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 1;
    if (a == 0) return 1;                               /* 0.0.0.0 */
    if (a == 127) return 1;                             /* 回环 */
    if (a >= 224 && a <= 239) return 1;                 /* 组播 */
    if (a == 255 && b == 255 && c == 255 && d == 255) return 1; /* 广播 */
    if (a == 169 && b == 254) return 1;                 /* 链路本地 */
    if (d == 255 || d == 0) return 1;                   /* 子网广播/网络地址 */
    return 0;
}

/* 本地端点 -> PID：先精确匹配本地 IP，再退回通配 0.0.0.0，最后按端口兜底（IPv6/双栈） */
static DWORD LookupPidForEndpoint(const char* local_ip, unsigned short port) {
    DWORD pid = 0;
    if (!g_portmap_cs_inited) return 0;
    if (!local_ip) local_ip = "";
    EnterCriticalSection(&g_portmap_cs);
    for (int pass = 0; pass < 3 && pid == 0; pass++) {
        for (int i = 0; i < g_port_map_cnt; i++) {
            if (g_port_map[i].port != port) continue;
            if (pass == 0 && strcmp(g_port_map[i].ip, local_ip) != 0) continue;
            if (pass == 1 &&
                strcmp(g_port_map[i].ip, "0.0.0.0") != 0 &&
                strcmp(g_port_map[i].ip, "*") != 0) continue;
            if (g_port_map[i].pid != 0) {
                pid = g_port_map[i].pid;
                break;
            }
        }
    }
    LeaveCriticalSection(&g_portmap_cs);
    return pid;
}

static void RefreshUdpPortMap(void) {
    if (!g_portmap_cs_inited) return;

    /* IPv4 端点表 */
    PMIB_UDPTABLE_OWNER_PID p4 = NULL;
    DWORD sz = 0;
    if (GetExtendedUdpTable(NULL, &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) != ERROR_INSUFFICIENT_BUFFER)
        return;
    p4 = (PMIB_UDPTABLE_OWNER_PID)malloc(sz);
    if (!p4) return;
    if (GetExtendedUdpTable(p4, &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) != NO_ERROR) {
        free(p4);
        return;
    }

    /* IPv6 端点表：双栈 socket 只出现在 udp6 里，却会发出 IPv4 报文 */
    PMIB_UDP6TABLE_OWNER_PID p6 = NULL;
    DWORD sz6 = 0;
    if (GetExtendedUdpTable(NULL, &sz6, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER) {
        p6 = (PMIB_UDP6TABLE_OWNER_PID)malloc(sz6);
        if (p6 && GetExtendedUdpTable(p6, &sz6, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0) != NO_ERROR) {
            free(p6);
            p6 = NULL;
        }
    }

    EnterCriticalSection(&g_portmap_cs);
    g_port_map_cnt = 0;
    for (DWORD i = 0; i < p4->dwNumEntries && g_port_map_cnt < MAX_PORT_MAP; i++) {
        struct in_addr a;
        char ipbuf[16] = {0};
        a.S_un.S_addr = p4->table[i].dwLocalAddr;
        inet_ntop(AF_INET, &a, ipbuf, (socklen_t)sizeof(ipbuf));
        strncpy(g_port_map[g_port_map_cnt].ip, ipbuf, 15);
        g_port_map[g_port_map_cnt].ip[15] = '\0';
        g_port_map[g_port_map_cnt].port = (unsigned short)ntohs((u_short)p4->table[i].dwLocalPort);
        g_port_map[g_port_map_cnt].pid = p4->table[i].dwOwningPid;
        g_port_map_cnt++;
    }
    if (p6) {
        for (DWORD i = 0; i < p6->dwNumEntries && g_port_map_cnt < MAX_PORT_MAP; i++) {
            strncpy(g_port_map[g_port_map_cnt].ip, "*", 15);
            g_port_map[g_port_map_cnt].ip[15] = '\0';
            g_port_map[g_port_map_cnt].port = (unsigned short)ntohs((u_short)p6->table[i].dwLocalPort);
            g_port_map[g_port_map_cnt].pid = p6->table[i].dwOwningPid;
            g_port_map_cnt++;
        }
        free(p6);
    }
    LeaveCriticalSection(&g_portmap_cs);

    free(p4);
}

/* 端点表刷新线程：100ms 一次，保证短命 socket 也能被归因到 PID */
static DWORD WINAPI UdpPortMapRefreshThread(LPVOID param) {
    (void)param;
    int tick = 0;
    while (g_capture_running) {
        RefreshUdpPortMap();
        if (++tick >= 300) {   /* 约 30 秒重采一次本机地址（VPN/DHCP 变化后仍能判定方向） */
            CollectLocalIPv4();
            tick = 0;
        }
        Sleep(PORT_MAP_REFRESH_MS);
    }
    return 0;
}

/* 解析链路层 -> IPv4 -> UDP，拿到完整五元组后写入统一行表 */
static void ProcessUdpPacket(pcap_pkthdr_t* hdr, const unsigned char* data, int linktype) {
    if (!hdr || !data) return;

    unsigned int off = 0;
    unsigned short eth_type = 0;

    if (linktype == 1) {                 /* DLT_EN10MB：以太网 */
        if (hdr->caplen < 14) return;
        eth_type = (unsigned short)((data[12] << 8) | data[13]);
        off = 14;
        while ((eth_type == 0x8100 || eth_type == 0x88a8) && hdr->caplen >= off + 4) {
            eth_type = (unsigned short)((data[off + 2] << 8) | data[off + 3]);
            off += 4;
        }
    } else if (linktype == 113) {        /* DLT_LINUX_SLL */
        if (hdr->caplen < 16) return;
        eth_type = (unsigned short)((data[14] << 8) | data[15]);
        off = 16;
    } else if (linktype == 101 || linktype == 12) {  /* DLT_RAW */
        eth_type = 0x0800;
        off = 0;
    } else {
        return;
    }

    if (eth_type != 0x0800) return;      /* 目前只处理 IPv4 */
    if (hdr->caplen < off + 20) return;

    const unsigned char* ip = data + off;
    if ((ip[0] >> 4) != 4) return;
    int ihl = (ip[0] & 0x0f) * 4;
    if (ihl < 20) return;
    unsigned char l4 = ip[9];
    if (l4 != 1 && l4 != 17 && l4 != 6) return;   /* 只认 UDP / ICMP / TCP */
    if (hdr->caplen < off + (unsigned)ihl) return;

    char src[16], dst[16];
    snprintf(src, sizeof(src), "%u.%u.%u.%u", ip[12], ip[13], ip[14], ip[15]);
    snprintf(dst, sizeof(dst), "%u.%u.%u.%u", ip[16], ip[17], ip[18], ip[19]);

    char local_ip[16], remote_ip[16];
    int outbound;
    if (IsLocalIPString(src)) {
        outbound = 1;
        snprintf(local_ip, sizeof(local_ip), "%s", src);
        snprintf(remote_ip, sizeof(remote_ip), "%s", dst);
    } else if (IsLocalIPString(dst)) {
        outbound = 0;
        snprintf(local_ip, sizeof(local_ip), "%s", dst);
        snprintf(remote_ip, sizeof(remote_ip), "%s", src);
    } else {
        return;                          /* 既非本机发出、也非发往本机 */
    }
    if (IsNoisePeer(remote_ip)) return;

    if (l4 == 6) {
        /* TCP：解析出站 443 的 TLS ClientHello SNI，按域名命中（规避 CDN 实连 IP≠解析 IP） */
        if (hdr->caplen < off + (unsigned)ihl + 20) return;
        const unsigned char* tcp = ip + ihl;
        unsigned short sport = (unsigned short)((tcp[0] << 8) | tcp[1]);
        unsigned short dport = (unsigned short)((tcp[2] << 8) | tcp[3]);
        int thl = (tcp[12] >> 4) * 4;
        if (thl < 20) thl = 20;
        unsigned short lport = outbound ? sport : dport;
        unsigned short rport = outbound ? dport : sport;
        if (outbound && rport == 443 && hdr->caplen >= off + (unsigned)ihl + (unsigned)thl) {
            const unsigned char* payload = tcp + thl;
            int plen = (int)(hdr->caplen - off - ihl - thl);
            HandleTcp443Sni(payload, plen, local_ip, lport, remote_ip, rport);
        }
        return;
    }

    if (l4 == 1) {
        /* ICMP（如 ping）：无端口，按「对端 IP」记录；进程无法按端口归因（未知进程） */
        AddOrUpdateRow(2, local_ip, 0, remote_ip, 0, 0);
        return;
    }

    if (hdr->caplen < off + (unsigned)ihl + 8) return;
    const unsigned char* udp = ip + ihl;
    unsigned short sport = (unsigned short)((udp[0] << 8) | udp[1]);
    unsigned short dport = (unsigned short)((udp[2] << 8) | udp[3]);
    unsigned short local_port = outbound ? sport : dport;
    unsigned short remote_port = outbound ? dport : sport;

    /* 抓包只给出包，进程归属靠本地端点索引；短命 socket 首次可能查不到，打印时再补 */
    DWORD pid = LookupPidForEndpoint(local_ip, local_port);
    AddOrUpdateRow(1, local_ip, local_port, remote_ip, remote_port, pid);
}

static DWORD WINAPI UdpCaptureThread(LPVOID param) {
    CapCtx* ctx = (CapCtx*)param;
    if (!ctx) return 0;
    while (g_capture_running) {
        pcap_pkthdr_t* hdr = NULL;
        const unsigned char* data = NULL;
        int r = g_pcap_next_ex(ctx->handle, &hdr, &data);
        if (r == 1) {
            ProcessUdpPacket(hdr, data, ctx->linktype);
        } else if (r == 0) {
            /* 抓包超时，继续 */
        } else {
            break;
        }
    }
    return 0;
}

static void SetUpUdpCapture(void) {
    if (!g_portmap_cs_inited) {
        InitializeCriticalSection(&g_portmap_cs);
        g_portmap_cs_inited = 1;
    }
    CollectLocalIPv4();   /* 回退路径也要判定方向，这个表无论有没有 Npcap 都要有 */

    g_wpcap = LoadLibraryA("wpcap.dll");
    if (!g_wpcap) {
        printf("[UDP抓包] 未找到 wpcap.dll，请先安装 Npcap（https://npcap.com/）。本次跳过 UDP 抓包。\n");
        return;
    }
    g_pcap_findalldevs = (int(*)(pcap_if_t**, char*))GetProcAddress(g_wpcap, "pcap_findalldevs");
    g_pcap_freealldevs = (void(*)(pcap_if_t*))GetProcAddress(g_wpcap, "pcap_freealldevs");
    g_pcap_open_live = (void*(*)(const char*, int, int, int, char*))GetProcAddress(g_wpcap, "pcap_open_live");
    g_pcap_compile = (int(*)(void*, bpf_program_t*, const char*, int, unsigned int))GetProcAddress(g_wpcap, "pcap_compile");
    g_pcap_setfilter = (int(*)(void*, bpf_program_t*))GetProcAddress(g_wpcap, "pcap_setfilter");
    g_pcap_next_ex = (int(*)(void*, pcap_pkthdr_t**, const unsigned char**))GetProcAddress(g_wpcap, "pcap_next_ex");
    g_pcap_datalink = (int(*)(void*))GetProcAddress(g_wpcap, "pcap_datalink");
    g_pcap_close = (void(*)(void*))GetProcAddress(g_wpcap, "pcap_close");
    g_pcap_freecode = (void(*)(bpf_program_t*))GetProcAddress(g_wpcap, "pcap_freecode");
    if (!g_pcap_findalldevs || !g_pcap_open_live || !g_pcap_next_ex) {
        printf("[UDP抓包] wpcap.dll 函数解析失败，跳过 UDP 抓包。\n");
        return;
    }

    pcap_if_t* devs = NULL;
    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    if (g_pcap_findalldevs(&devs, errbuf) != 0) {
        printf("[UDP抓包] 枚举网卡失败: %s\n", errbuf);
        return;
    }

    g_capture_running = 1;
    CreateThread(NULL, 0, UdpPortMapRefreshThread, NULL, 0, NULL);  /* 端点表刷新线程 */

    int opened = 0;
    for (pcap_if_t* d = devs; d; d = d->next) {
        if (!d->name) continue;
        char eb[PCAP_ERRBUF_SIZE] = {0};
        /* 非混杂模式：只收本机流量，减少无关噪声 */
        void* h = g_pcap_open_live(d->name, 65536, 0, 200, eb);
        if (!h) continue;
        if (g_pcap_compile && g_pcap_setfilter && g_pcap_freecode) {
            bpf_program_t prog;
            if (g_pcap_compile(h, &prog, "udp or icmp or (tcp port 443)", 1, 0xffffff) == 0) {
                g_pcap_setfilter(h, &prog);
                g_pcap_freecode(&prog);
            }
        }
        CapCtx* ctx = (CapCtx*)calloc(1, sizeof(CapCtx));
        if (!ctx) {
            g_pcap_close(h);
            continue;
        }
        ctx->handle = h;
        ctx->linktype = g_pcap_datalink ? g_pcap_datalink(h) : 1;
        CreateThread(NULL, 0, UdpCaptureThread, ctx, 0, NULL);
        opened++;
    }
    g_pcap_freealldevs(devs);

    if (opened > 0) {
        g_capture_enabled = 1;
        printf("[UDP抓包] 已开始抓包（%d 个网卡），UDP 外联将显示真实源/目的地址与端口。\n", opened);
    } else {
        printf("[UDP抓包] 未能打开任何网卡（可能需要管理员权限或未安装 Npcap）。\n");
    }
}

/* =====================================================================
 * 目标模式（-t / -d / -w）：TCP + UDP 统一命中
 * - 目标清单：-t 可重复指定多个 IP；-d 域名可与 -t 共存（域名解析结果定期刷新）
 * - UDP 命中依赖 Npcap 抓包（Windows 的 UDP 端点表没有对端地址）；
 *   未安装 Npcap 时自动退化为「只匹配 TCP」，不会编造 UDP 命中。
 * - 命中输出与全局模式同一套五元组格式；飞书消息带「协议」字段。
 * ===================================================================== */
#define MAX_HITS 512

/* --- 目标清单 --- */
static char g_target_static[MAX_IPS][INET_ADDRSTRLEN];
static int  g_target_static_cnt = 0;
static char g_target_domain_ips[MAX_IPS][INET_ADDRSTRLEN];
static int  g_target_domain_cnt = 0;
static char g_target_domain[256] = {0};
static int  g_target_is_domain = 0;
static char g_target_pattern[INET_ADDRSTRLEN] = {0};
static int  g_target_is_wildcard = 0;
static int  g_udp_target_mode = 1;      /* --no-udp 关闭目标模式 UDP */

/* 由 TLS SNI 动态补入的“域名实际对端 IP”（CDN 边缘 IP），用于弥补解析 IP≠实连 IP */
#define MAX_DOMAIN_EXTRA 256
static char g_target_domain_extra[MAX_DOMAIN_EXTRA][INET_ADDRSTRLEN];
static int  g_target_domain_extra_cnt = 0;

/* --- 命中记录：同一端点只在首见时告警 --- */
typedef struct {
    int used;
    int proto;                          /* 0=TCP 1=UDP */
    char local_ip[INET_ADDRSTRLEN];
    unsigned short local_port;
    char remote_ip[INET_ADDRSTRLEN];
    unsigned short remote_port;
    DWORD pid;
    unsigned long hits;                 /* TCP：命中轮次；UDP：已计入包数 */
    unsigned long total;                /* UDP：累计包数 */
    DWORD first_tick;
    DWORD last_tick;
} HitRec;

static HitRec g_hits[MAX_HITS];
static unsigned long g_new_endpoints_30s = 0;
static unsigned long g_udp_pkts_30s = 0;

static BOOL MatchTargetIp(const char* ip) {
    if (!ip || !ip[0]) return FALSE;
    for (int i = 0; i < g_target_static_cnt; i++) {
        if (strcmp(ip, g_target_static[i]) == 0) return TRUE;
    }
    for (int i = 0; i < g_target_domain_cnt; i++) {
        if (strcmp(ip, g_target_domain_ips[i]) == 0) return TRUE;
    }
    if (g_extra_cs_inited) {
        EnterCriticalSection(&g_extra_cs);
        for (int i = 0; i < g_target_domain_extra_cnt; i++) {
            if (strcmp(ip, g_target_domain_extra[i]) == 0) { LeaveCriticalSection(&g_extra_cs); return TRUE; }
        }
        LeaveCriticalSection(&g_extra_cs);
    }
    if (g_target_is_wildcard && match_wildcard_ip(g_target_pattern, ip)) return TRUE;
    return FALSE;
}

/* 把 TLS SNI 命中的对端 IP 并入域名目标集合（去重、带锁，供抓包线程调用） */
static void AddTargetDomainIp(const char* ip) {
    if (!ip || !ip[0] || !g_extra_cs_inited) return;
    EnterCriticalSection(&g_extra_cs);
    for (int i = 0; i < g_target_domain_extra_cnt; i++) {
        if (strcmp(g_target_domain_extra[i], ip) == 0) { LeaveCriticalSection(&g_extra_cs); return; }
    }
    if (g_target_domain_extra_cnt < MAX_DOMAIN_EXTRA) {
        strncpy(g_target_domain_extra[g_target_domain_extra_cnt], ip, INET_ADDRSTRLEN - 1);
        g_target_domain_extra[g_target_domain_extra_cnt][INET_ADDRSTRLEN - 1] = '\0';
        g_target_domain_extra_cnt++;
    }
    LeaveCriticalSection(&g_extra_cs);
}

/* 大小写无关比较 */
static int ci_equal(const char* a, const char* b) {
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return 0;
        a++; b++;
    }
    return (*a == '\0' && *b == '\0');
}

/* SNI 与目标域名的匹配：相等 或 以 “.域名” 结尾 */
static int DomainMatch(const char* sni, const char* domain) {
    if (!sni || !domain || !sni[0] || !domain[0]) return 0;
    size_t ls = strlen(sni), ld = strlen(domain);
    if (ls == ld) return ci_equal(sni, domain);
    if (ls > ld && sni[ls - ld - 1] == '.') return ci_equal(sni + (ls - ld), domain);
    return 0;
}

/* 从 TCP 载荷解析 TLS ClientHello 的 server_name(SNI) */
static int ParseClientHelloSni(const unsigned char* p, int len, char* out, size_t outsz) {
    if (!p || len < 6 || outsz == 0) return 0;
    if (p[0] != 0x16) return 0;                 /* TLS handshake */
    int rec_len = (p[3] << 8) | p[4];
    const unsigned char* d = p + 5;
    int dlen = rec_len;
    if (dlen > len - 5) dlen = len - 5;
    if (dlen < 4 || d[0] != 0x01) return 0;     /* ClientHello */
    int pos = 4;
    if (pos + 2 + 32 > dlen) return 0;
    pos += 2 + 32;                              /* version + random */
    if (pos + 1 > dlen) return 0;
    pos += 1 + d[pos];                          /* session_id */
    if (pos + 2 > dlen) return 0;
    pos += 2 + ((d[pos] << 8) | d[pos + 1]);    /* cipher_suites */
    if (pos + 1 > dlen) return 0;
    pos += 1 + d[pos];                          /* compression_methods */
    if (pos + 2 > dlen) return 0;
    int ext_total = (d[pos] << 8) | d[pos + 1];
    pos += 2;
    int end = pos + ext_total;
    if (end > dlen) end = dlen;
    while (pos + 4 <= end) {
        int etype = (d[pos] << 8) | d[pos + 1];
        int elen = (d[pos + 2] << 8) | d[pos + 3];
        pos += 4;
        if (etype == 0x0000) {                  /* server_name */
            if (elen >= 5 && pos + elen <= dlen) {
                int nlen = (d[pos + 3] << 8) | d[pos + 4];
                if (nlen > 0 && 5 + nlen <= elen && (size_t)nlen < outsz) {
                    memcpy(out, d + pos + 5, nlen);
                    out[nlen] = '\0';
                    return 1;
                }
            }
            return 0;
        }
        pos += elen;
    }
    return 0;
}

static void DescribeTargets(char* out, size_t n) {
    size_t used = 0;
    if (!out || n < 4) return;
    out[0] = '\0';
    if (g_target_is_wildcard) {
        int w = snprintf(out, n, "- %s (通配符)\n", g_target_pattern);
        if (w < 0 || (size_t)w >= n) return;
        used = (size_t)w;
    }
    for (int i = 0; i < g_target_static_cnt; i++) {
        if (used + 24 >= n) return;
        int w = snprintf(out + used, n - used, "- %s\n", g_target_static[i]);
        if (w < 0 || (size_t)w >= n - used) return;
        used += (size_t)w;
    }
    for (int i = 0; i < g_target_domain_cnt; i++) {
        if (used + 48 >= n) return;
        int w = snprintf(out + used, n - used, "- %s (域名 %s)\n",
                         g_target_domain_ips[i], g_target_domain);
        if (w < 0 || (size_t)w >= n - used) return;
        used += (size_t)w;
    }
}

/* SNI 命中：把该连接的对端(边缘)IP 并入域名目标集合，供 TCP/UDP/ICMP 匹配复用 */
static void HandleTcp443Sni(const unsigned char* payload, int len,
                            const char* local_ip, unsigned short local_port,
                            const char* remote_ip, unsigned short remote_port) {
    (void)local_ip; (void)local_port;
    if (!g_target_is_domain || !g_target_domain[0]) return;   /* 仅域名监控时解析 SNI */
    if (remote_port != 443 || !remote_ip || !remote_ip[0]) return;
    char sni[256];
    if (ParseClientHelloSni(payload, len, sni, sizeof(sni)) && DomainMatch(sni, g_target_domain)) {
        AddTargetDomainIp(remote_ip);
    }
}

static HitRec* FindHit(int proto,
                       const char* local_ip, unsigned short local_port,
                       const char* remote_ip, unsigned short remote_port,
                       DWORD pid) {
    (void)pid;   /* 端点身份 = 五元组去掉 PID；PID 只用于展示，避免迟到归因造成重复告警 */
    for (int i = 0; i < MAX_HITS; i++) {
        HitRec* h = &g_hits[i];
        if (!h->used || h->proto != proto) continue;
        if (h->local_port == local_port && h->remote_port == remote_port &&
            strcmp(h->local_ip, local_ip) == 0 &&
            strcmp(h->remote_ip, remote_ip) == 0) {
            return h;
        }
    }
    return NULL;
}

static HitRec* TakeHit(int proto,
                       const char* local_ip, unsigned short local_port,
                       const char* remote_ip, unsigned short remote_port,
                       DWORD pid) {
    HitRec* h = FindHit(proto, local_ip, local_port, remote_ip, remote_port, pid);
    if (h) return h;
    for (int i = 0; i < MAX_HITS; i++) {
        if (!g_hits[i].used) {
            h = &g_hits[i];
            memset(h, 0, sizeof(*h));
            h->used = 1;
            h->proto = proto;
            strncpy(h->local_ip, local_ip, INET_ADDRSTRLEN - 1);
            h->local_port = local_port;
            strncpy(h->remote_ip, remote_ip, INET_ADDRSTRLEN - 1);
            h->remote_port = remote_port;
            h->pid = pid;
            h->first_tick = GetTickCount();
            h->last_tick = h->first_tick;
            return h;
        }
    }
    return NULL;
}

/* 命中上报：控制台（统一五元组格式）+ 飞书（同一 IP 每 -n 秒最多推一次，窗口内只计数） */
static void ReportTargetHit(int proto,
                            const char* local_ip, unsigned short local_port,
                            const char* remote_ip, unsigned short remote_port,
                            DWORD pid, const char* name, const char* path) {
    SYSTEMTIME st;
    GetLocalTime(&st);

    g_match_count_30s++;
    g_new_endpoints_30s++;

    g_last_connection.valid = TRUE;
    g_last_connection.is_udp = (proto == 1);
    g_last_connection.proto = proto;
    g_last_connection.pid = pid;
    strncpy(g_last_connection.name, name ? name : "", MAX_PROCESS_NAME - 1);
    g_last_connection.name[MAX_PROCESS_NAME - 1] = '\0';
    strncpy(g_last_connection.path, path ? path : "", MAX_PROCESS_PATH - 1);
    g_last_connection.path[MAX_PROCESS_PATH - 1] = '\0';
    strncpy(g_last_connection.local_ip, local_ip ? local_ip : "", sizeof(g_last_connection.local_ip) - 1);
    g_last_connection.local_ip[sizeof(g_last_connection.local_ip) - 1] = '\0';
    strncpy(g_last_connection.remote_ip, remote_ip ? remote_ip : "", sizeof(g_last_connection.remote_ip) - 1);
    g_last_connection.remote_ip[sizeof(g_last_connection.remote_ip) - 1] = '\0';
    g_last_connection.local_port = local_port;
    g_last_connection.remote_port = remote_port;
    g_last_connection.time = st;

    printf("\n%-4s %-15s %-5u -> %-15s %-8u %-6lu %-25s %s\n",
           ProtoLabel(proto),
           g_last_connection.local_ip, (unsigned)local_port,
           g_last_connection.remote_ip, (unsigned)remote_port,
           (unsigned long)pid,
           g_last_connection.name,
           g_last_connection.path);

    if (strlen(g_webhook_url) == 0) return;

    /* 按远端 IP 限流：窗口内只推一次，其余只计数 */
    unsigned long window_hits = 0;
    unsigned long sent_total = 0;
    if (!NotifyGate(g_last_connection.remote_ip, &window_hits, &sent_total)) {
        printf("      ↳ 同一目标 IP [%s] 已在 %lu 秒窗口内推送过，本次仅计数（窗口累计 %lu 次）\n",
               g_last_connection.remote_ip, g_notify_window_ms / 1000, window_hits);
        return;
    }

    char msg[3072];
    snprintf(msg, sizeof(msg),
             "检测到与目标地址的连接\n"
             "时间: %04d-%02d-%02d %02d:%02d:%02d\n"
             "协议: %s\n"
             "进程ID: %lu\n"
             "进程名称: %s\n"
             "进程路径: %s\n"
             "本地地址: %s:%u\n"
             "远程地址: %s:%u\n"
             "本窗口累计命中: %lu 次（同一 IP 每 %lu 秒最多推一次）\n"
             "该 IP 累计推送: %lu 次\n",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
             ProtoLabel(proto),
             (unsigned long)pid,
             g_last_connection.name,
             g_last_connection.path,
             g_last_connection.local_ip, (unsigned)local_port,
             g_last_connection.remote_ip, (unsigned)remote_port,
             window_hits, g_notify_window_ms / 1000, sent_total);
    SendFeishuNotification(msg);
}

/* TCP：连接表轮询 + 目标匹配（首见该 4 元组才告警，避免 200ms 轮询刷屏） */
static void ScanTargetTcp(void) {
    PMIB_TCPTABLE2 p = NULL;
    DWORD sz = 0;
    if (GetTcpTable2(NULL, &sz, TRUE) != ERROR_INSUFFICIENT_BUFFER) return;
    p = (PMIB_TCPTABLE2)malloc(sz);
    if (!p) return;
    if (GetTcpTable2(p, &sz, TRUE) != NO_ERROR) {
        free(p);
        return;
    }

    for (DWORD i = 0; i < p->dwNumEntries; i++) {
        struct in_addr a;
        char remote_ip[INET_ADDRSTRLEN] = {0};
        char local_ip[INET_ADDRSTRLEN] = {0};

        a.S_un.S_addr = p->table[i].dwRemoteAddr;
        inet_ntop(AF_INET, &a, remote_ip, sizeof(remote_ip));
        if (!MatchTargetIp(remote_ip)) continue;

        a.S_un.S_addr = p->table[i].dwLocalAddr;
        inet_ntop(AF_INET, &a, local_ip, sizeof(local_ip));

        DWORD pid = p->table[i].dwOwningPid;
        unsigned short lport = ntohs((u_short)p->table[i].dwLocalPort);
        unsigned short rport = ntohs((u_short)p->table[i].dwRemotePort);

        HitRec* h = TakeHit(0, local_ip, lport, remote_ip, rport, pid);
        if (!h) continue;

        DWORD nowt = GetTickCount();
        if (h->hits > 0) {
            /* 10 分钟无活动后再次连上同一 4 元组：视为新连接，重新告警 */
            if (nowt - h->last_tick <= 600000) {
                h->hits++;
                h->last_tick = nowt;
                continue;
            }
        }
        h->hits = 1;
        h->last_tick = nowt;

        char name[MAX_PROCESS_NAME] = {0};
        char path[MAX_PROCESS_PATH] = {0};
        GetProcessInfoCached(pid, name, sizeof(name), path, sizeof(path));
        ReportTargetHit(0, local_ip, lport, remote_ip, rport, pid, name, path);
    }

    free(p);
}

/* UDP：从抓包行表读取真实五元组 + 目标匹配（按包数增量计数） */
static void ScanTargetUdp(void) {
    if (!g_rows_cs_inited) return;

    typedef struct {
        char local_ip[INET_ADDRSTRLEN];
        unsigned short local_port;
        char remote_ip[INET_ADDRSTRLEN];
        unsigned short remote_port;
        DWORD pid;
        char name[MAX_PROCESS_NAME];
        char path[MAX_PROCESS_PATH];
    } PendHit;

    PendHit pend[16];
    int np = 0;
    unsigned long new_pkts = 0;
    DWORD now = GetTickCount();

    EnterCriticalSection(&g_rows_cs);
    for (int i = 0; i < MAX_SEEN_IPS; i++) {
        ConnRow* r = &g_rows[i];
        if (!r->used || r->proto != 1) continue;
        if (r->remote_ip[0] == '\0') continue;     /* 端点表行，对端未知 */
        if (!MatchTargetIp(r->remote_ip)) continue;

        /* 迟到归因：首包没查到 PID 的行，用最新端点表补一次（只对 pid==0 的行做） */
        if (r->pid == 0) {
            DWORD pid2 = LookupPidForEndpoint(r->local_ip, r->local_port);
            if (pid2 != 0) {
                char nm[MAX_PROCESS_NAME] = {0};
                char pt[MAX_PROCESS_PATH] = {0};
                GetProcessInfoCached(pid2, nm, sizeof(nm), pt, sizeof(pt));
                if (nm[0] && strcmp(nm, "未知进程") != 0) {
                    r->pid = pid2;
                    strncpy(r->name, nm, MAX_PROCESS_NAME - 1);
                    strncpy(r->path, pt, MAX_PROCESS_PATH - 1);
                    r->pid_known = 1;
                }
            }
        }

        HitRec* h = FindHit(1, r->local_ip, r->local_port, r->remote_ip, r->remote_port, r->pid);
        int need_report = 0;
        if (!h) {
            h = TakeHit(1, r->local_ip, r->local_port, r->remote_ip, r->remote_port, r->pid);
            if (!h) continue;
            h->hits = r->pkts ? r->pkts : 1;
            h->total = h->hits;
            h->last_tick = r->last_tick;
            need_report = 1;              /* 新端点：首见即告警 */
        } else {
            if (r->pkts > h->hits) {
                unsigned long delta = r->pkts - h->hits;
                h->hits = r->pkts;
                h->total += delta;
                new_pkts += delta;
            }
            if (h->pid == 0 && r->pid != 0) h->pid = r->pid;
            if (h->last_tick != 0 && (now - h->last_tick) > 600000) {
                /* 10 分钟无活动后再次出现：视为新外联，重新告警 */
                h->hits = r->pkts ? r->pkts : 1;
                need_report = 1;
            }
            h->last_tick = r->last_tick;
        }

        if (need_report && np < (int)(sizeof(pend) / sizeof(pend[0]))) {
            strncpy(pend[np].local_ip, r->local_ip, INET_ADDRSTRLEN - 1);
            pend[np].local_ip[INET_ADDRSTRLEN - 1] = '\0';
            pend[np].local_port = r->local_port;
            strncpy(pend[np].remote_ip, r->remote_ip, INET_ADDRSTRLEN - 1);
            pend[np].remote_ip[INET_ADDRSTRLEN - 1] = '\0';
            pend[np].remote_port = r->remote_port;
            pend[np].pid = r->pid;
            strncpy(pend[np].name, r->name, MAX_PROCESS_NAME - 1);
            pend[np].name[MAX_PROCESS_NAME - 1] = '\0';
            strncpy(pend[np].path, r->path, MAX_PROCESS_PATH - 1);
            pend[np].path[MAX_PROCESS_PATH - 1] = '\0';
            np++;
        }
    }
    LeaveCriticalSection(&g_rows_cs);

    if (new_pkts > 0) g_udp_pkts_30s += new_pkts;

    /* 锁外上报：飞书是同步 HTTP，绝不能持锁发 */
    for (int i = 0; i < np; i++) {
        ReportTargetHit(1, pend[i].local_ip, pend[i].local_port,
                        pend[i].remote_ip, pend[i].remote_port,
                        pend[i].pid, pend[i].name, pend[i].path);
    }
}

/* ICMP（ping）：从抓包行表(proto==2)按对端 IP 匹配目标；首见告警 */
static void ScanTargetIcmp(void) {
    if (!g_rows_cs_inited) return;
    typedef struct { char local_ip[INET_ADDRSTRLEN]; char remote_ip[INET_ADDRSTRLEN]; } PendHit;
    PendHit pend[16];
    int np = 0;
    DWORD now = GetTickCount();
    EnterCriticalSection(&g_rows_cs);
    for (int i = 0; i < MAX_SEEN_IPS; i++) {
        ConnRow* r = &g_rows[i];
        if (!r->used || r->proto != 2) continue;
        if (r->remote_ip[0] == '\0') continue;
        if (!MatchTargetIp(r->remote_ip)) continue;

        HitRec* h = FindHit(2, r->local_ip, 0, r->remote_ip, 0, 0);
        int need = 0;
        if (!h) {
            h = TakeHit(2, r->local_ip, 0, r->remote_ip, 0, 0);
            if (!h) continue;
            h->hits = 1;
            h->last_tick = r->last_tick;
            need = 1;
        } else {
            if (h->last_tick != 0 && (now - h->last_tick) > 600000) {
                h->hits = 1;
                need = 1;          /* 10 分钟无活动后再现，重新告警 */
            }
            h->last_tick = r->last_tick;
        }
        if (need && np < (int)(sizeof(pend) / sizeof(pend[0]))) {
            strncpy(pend[np].local_ip, r->local_ip, INET_ADDRSTRLEN - 1);
            pend[np].local_ip[INET_ADDRSTRLEN - 1] = '\0';
            strncpy(pend[np].remote_ip, r->remote_ip, INET_ADDRSTRLEN - 1);
            pend[np].remote_ip[INET_ADDRSTRLEN - 1] = '\0';
            np++;
        }
    }
    LeaveCriticalSection(&g_rows_cs);

    for (int i = 0; i < np; i++) {
        ReportTargetHit(2, pend[i].local_ip, 0, pend[i].remote_ip, 0, 0,
                        "未知进程", "ICMP 无端口，无法归因进程");
    }
}

/* 周期聚合：控制台 + 飞书（按 -s 节流） */
static void PrintTargetSummary(void) {
    DWORD now_tick = GetTickCount();
    if (now_tick - g_last_summary_tick < g_notify_interval_ms) return;

    if (g_match_count_30s > 0 && g_last_connection.valid) {
        const char* proto = ProtoLabel(g_last_connection.proto);
        printf("\n最近 %lu 秒：新增命中端点 %lu 个", g_notify_interval_ms / 1000, g_new_endpoints_30s);
        if (g_udp_pkts_30s > 0) printf("，UDP 命中 %lu 包", g_udp_pkts_30s);
        if (g_notify_suppressed > 0) printf("，飞书限流抑制 %lu 次", g_notify_suppressed);
        printf("\n最近一次命中：\n");
        printf("时间: %04d-%02d-%02d %02d:%02d:%02d\n",
               g_last_connection.time.wYear, g_last_connection.time.wMonth, g_last_connection.time.wDay,
               g_last_connection.time.wHour, g_last_connection.time.wMinute, g_last_connection.time.wSecond);
        printf("协议: %s\n", proto);
        printf("进程ID: %lu\n", (unsigned long)g_last_connection.pid);
        printf("进程名称: %s\n", g_last_connection.name);
        printf("进程路径: %s\n", g_last_connection.path);
        printf("本地地址: %s:%u\n", g_last_connection.local_ip, (unsigned)g_last_connection.local_port);
        printf("远程地址: %s:%u\n", g_last_connection.remote_ip, (unsigned)g_last_connection.remote_port);

        if (strlen(g_webhook_url) > 0) {
            char msg[4096];
            snprintf(msg, sizeof(msg),
                     "最近 %lu 秒：新增命中端点 %lu 个，UDP 命中 %lu 包，飞书限流抑制 %lu 次\n"
                     "最近一次命中：\n"
                     "时间: %04d-%02d-%02d %02d:%02d:%02d\n"
                     "协议: %s\n"
                     "进程ID: %lu\n"
                     "进程名称: %s\n"
                     "进程路径: %s\n"
                     "本地地址: %s:%u\n"
                     "远程地址: %s:%u\n",
                     g_notify_interval_ms / 1000, g_new_endpoints_30s, g_udp_pkts_30s, g_notify_suppressed,
                     g_last_connection.time.wYear, g_last_connection.time.wMonth, g_last_connection.time.wDay,
                     g_last_connection.time.wHour, g_last_connection.time.wMinute, g_last_connection.time.wSecond,
                     proto,
                     (unsigned long)g_last_connection.pid,
                     g_last_connection.name,
                     g_last_connection.path,
                     g_last_connection.local_ip, (unsigned)g_last_connection.local_port,
                     g_last_connection.remote_ip, (unsigned)g_last_connection.remote_port);
            SendFeishuNotification(msg);
        }
    } else {
        printf("\n最近 %lu 秒内未检测到与目标地址的连接\n", g_notify_interval_ms / 1000);
        if (g_udp_target_mode && !g_capture_enabled) {
            printf("提示: 未安装 Npcap（或非管理员），UDP 无法参与匹配，当前仅匹配 TCP\n");
        }
    }
    printf("==========================================\n");
    g_match_count_30s = 0;
    g_new_endpoints_30s = 0;
    g_udp_pkts_30s = 0;
    g_notify_suppressed = 0;
    g_last_connection.valid = FALSE;
    g_last_summary_tick = now_tick;
}

int main(int argc, char* argv[]) {
    // 设置控制台编码
    SetupConsole();

    // 命令行用法说明
    if (argc == 2 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) {
        printf("用法:\n");
        printf("  -t <IP或通配符IP>  监控指定 IPv4（可重复多次），如 115.120.245.134 或 115.*.*.134\n");
        printf("  -d <域名>          监控域名（自动解析并周期刷新，可与 -t 同时使用）\n");
        printf("  -a <秒>            全局监控模式，前台刷新间隔（默认5秒）\n");
        printf("  -w <webhook_url>   飞书 webhook 地址（TCP/UDP 命中均推送）\n");
        printf("  -n <秒>            同一目标 IP 的飞书推送间隔，默认60秒（窗口内只计数不重推）\n");
        printf("  -s <秒>            周期汇总通知间隔，默认30秒\n");
        printf("  --no-udp           目标模式下不监控 UDP（默认 TCP+UDP）\n");
        printf("  --no-listen        全局模式下隐藏 UDP 的 0.0.0.0 监听端点（降噪）\n");
        printf("直接执行(无参数): 实时统计本机所有IPv4连接(TCP+UDP)\n");
        return 0;
    }

    // 检查管理员权限
    if (!IsElevated()) {
        printf("需要管理员权限运行此程序\n");
        printf("请右键点击命令提示符，选择'以管理员身份运行'\n");
        return 1;
    }

    // 初始化Winsock
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        printf("WSAStartup失败\n");
        return 1;
    }

    BOOL all_mode = FALSE;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-t") == 0 && i + 1 < argc) {
            const char* v = argv[i + 1];
            if (is_wildcard_ip(v)) {
                g_target_is_wildcard = TRUE;
                strncpy(g_target_pattern, v, INET_ADDRSTRLEN - 1);
                printf("使用通配符IP模式: %s\n", g_target_pattern);
            } else if (!is_valid_ip(v)) {
                printf("错误: %s 不是有效的IP地址或通配符IP格式\n", v);
                printf("提示: 通配符示例 115.*.*.134 或 115.*.*.*\n");
                WSACleanup();
                return 1;
            } else {
                int dup = 0;
                for (int k = 0; k < g_target_static_cnt; k++) {
                    if (strcmp(g_target_static[k], v) == 0) { dup = 1; break; }
                }
                if (dup) {
                    printf("提示: 重复的目标 IP %s，已忽略\n", v);
                } else if (g_target_static_cnt < MAX_IPS) {
                    strncpy(g_target_static[g_target_static_cnt], v, INET_ADDRSTRLEN - 1);
                    g_target_static_cnt++;
                    printf("监控目标 IP: %s\n", v);
                } else {
                    printf("警告: 目标 IP 数量已达上限 %d，忽略 %s\n", MAX_IPS, v);
                }
            }
            i++;
        }
        else if (strcmp(argv[i], "-d") == 0 && i + 1 < argc) {
            if (is_valid_ip(argv[i + 1])) {
                printf("错误: %s 是IP地址,请使用 -t 参数\n", argv[i + 1]);
                WSACleanup();
                return 1;
            }
            g_target_is_domain = TRUE;
            strncpy(g_target_domain, argv[i + 1], sizeof(g_target_domain) - 1);
            if (!ResolveDomainMulti(g_target_domain, g_target_domain_ips, &g_target_domain_cnt)) {
                g_target_domain_cnt = 0;
                char single[INET_ADDRSTRLEN] = {0};
                if (!ResolveDomain(g_target_domain, single)) {
                    printf("错误: 无法解析域名 %s\n", argv[i + 1]);
                    WSACleanup();
                    return 1;
                }
                strncpy(g_target_domain_ips[0], single, INET_ADDRSTRLEN - 1);
                g_target_domain_cnt = 1;
            }
            printf("域名 %s 解析到以下 IPv4 地址:\n", g_target_domain);
            for (int j = 0; j < g_target_domain_cnt; j++) {
                printf("  - %s\n", g_target_domain_ips[j]);
            }
            i++;
        }
        else if (strcmp(argv[i], "-w") == 0 && i + 1 < argc) {
            strncpy(g_webhook_url, argv[i + 1], MAX_WEBHOOK_URL - 1);
            i++;
        }
        else if (strcmp(argv[i], "-s") == 0 && i + 1 < argc) {
            int sec = atoi(argv[i + 1]);
            if (sec <= 0) {
                printf("错误: -s 秒数必须大于0\n");
                WSACleanup();
                return 1;
            }
            g_notify_interval_ms = (DWORD)sec * 1000;
            i++;
        }
        else if (strcmp(argv[i], "-n") == 0 && i + 1 < argc) {
            int sec = atoi(argv[i + 1]);
            if (sec <= 0) {
                printf("错误: -n 秒数必须大于0\n");
                WSACleanup();
                return 1;
            }
            g_notify_window_ms = (DWORD)sec * 1000;
            i++;
        }
        else if (strcmp(argv[i], "-a") == 0 && i + 1 < argc) {
            int sec = atoi(argv[i + 1]);
            if (sec <= 0) {
                printf("错误: -a 刷新秒数必须大于0\n");
                WSACleanup();
                return 1;
            }
            g_print_interval_ms = (DWORD)sec * 1000;
            if (g_print_interval_ms < 500) g_print_interval_ms = 500;
            i++;
        }
        else if (strcmp(argv[i], "--no-listen") == 0) {
            g_hide_listen_endpoints = TRUE;
        }
        else if (strcmp(argv[i], "--no-udp") == 0) {
            g_udp_target_mode = 0;
        }
    }

    // 既没有 -t 也没有 -d：进入全局 IPv4 统计模式
    if (g_target_static_cnt == 0 && !g_target_is_domain && !g_target_is_wildcard) {
        all_mode = TRUE;
    }

    if (all_mode) {
        InitRowTable();
        SetUpUdpCapture();
        DWORD lastPrintTick = GetTickCount();
        while (1) {
            PrintAllIPv4Connections();
            // 抓包可用时，UDP 由抓包给出真实五元组；否则用端点表兜底（目的地址未知）
            if (!g_capture_enabled) PrintAllUdpEndpoints();

            DWORD now = GetTickCount();
            if (now - lastPrintTick >= g_print_interval_ms) {
                printf("\033[2J\033[H"); // 清屏重绘，避免旧表格叠行
                printf("采集方式: TCP=GetTcpTable2 连接表 | UDP=%s\n",
                       g_capture_enabled ? "Npcap 抓包（真实源/目的地址与端口）"
                                         : "UDP 端点表（目的地址未知，显示 *:*，PID/进程路径可解析）");
                PrintConnectionTable();
                printf("\n按 Ctrl+C 停止监控...\n");
                lastPrintTick = now;
            }

            Sleep(POLL_INTERVAL_MS); // 200ms 刷新一次快照
        }
    }

    /* ===================== 目标模式（-t / -d / -w） ===================== */

    printf("\n开始监控以下目标（TCP%s）...\n", g_udp_target_mode ? " + UDP" : "");
    if (g_target_is_wildcard) {
        printf("  - %s (通配符模式)\n", g_target_pattern);
    }
    for (int i = 0; i < g_target_static_cnt; i++) {
        printf("  - %s\n", g_target_static[i]);
    }
    for (int i = 0; i < g_target_domain_cnt; i++) {
        printf("  - %s (域名 %s)\n", g_target_domain_ips[i], g_target_domain);
    }
    printf("使用Ctrl+C停止监控\n");
    printf("==========================================\n");

    /* UDP 命中依赖抓包：目标模式下也要启动抓包线程 */
    InitRowTable();
    if (g_udp_target_mode) {
        SetUpUdpCapture();
        if (g_capture_enabled) {
            printf("[UDP] 抓包已启用：目标模式下 TCP/UDP 命中都会告警。\n");
        } else {
            printf("[UDP] 抓包未启用（需要 Npcap + 管理员权限）：目标模式仅能匹配 TCP。\n");
            printf("      安装 Npcap（https://npcap.com/）后重跑即可监控 UDP。\n");
        }
    } else {
        printf("[UDP] 目标模式 UDP 监控已关闭（--no-udp）。\n");
    }

    // 发送开始监控通知
    {
        char targets[1024] = {0};
        char start_msg[1400] = {0};
        DescribeTargets(targets, sizeof(targets));
        snprintf(start_msg, sizeof(start_msg),
                 "开始监控以下目标:\n%s协议: TCP%s\n",
                 targets,
                 g_udp_target_mode ? (g_capture_enabled ? " + UDP" : "（UDP 未启用：缺 Npcap）") : "（仅 TCP）");
        SendFeishuNotification(start_msg);
    }

    // 初始化统计时间
    g_last_summary_tick = GetTickCount();

    printf("等待检测到与目标的连接...\n");

    // 域名监控时定期重新解析 DNS，跟踪 IP 变化
    DWORD lastResolveTick = GetTickCount();
    const DWORD RESOLVE_INTERVAL_MS = 5000; // 每 5 秒刷新一次域名解析结果

    while (1) {
        // 域名模式：周期性刷新 IP 列表（只刷新域名那部分，不影响 -t 指定的 IP）
        if (g_target_is_domain) {
            DWORD now = GetTickCount();
            if (now - lastResolveTick >= RESOLVE_INTERVAL_MS) {
                char new_ips[MAX_IPS][INET_ADDRSTRLEN] = {0};
                int new_count = 0;
                if (ResolveDomainMulti(g_target_domain, new_ips, &new_count) && new_count > 0) {
                    int changed = (new_count != g_target_domain_cnt);
                    for (int i = 0; i < new_count && i < MAX_IPS; i++) {
                        if (strcmp(new_ips[i], g_target_domain_ips[i]) != 0) changed = 1;
                    }
                    if (changed) {
                        memset(g_target_domain_ips, 0, sizeof(g_target_domain_ips));
                        for (int i = 0; i < new_count && i < MAX_IPS; i++) {
                            strncpy(g_target_domain_ips[i], new_ips[i], INET_ADDRSTRLEN - 1);
                        }
                        g_target_domain_cnt = new_count;
                        printf("\n域名 %s 解析结果已刷新:\n", g_target_domain);
                        for (int i = 0; i < g_target_domain_cnt; i++) {
                            printf("  - %s\n", g_target_domain_ips[i]);
                        }
                        printf("==========================================\n");
                    }
                }
                lastResolveTick = now;
            }
        }

        ScanTargetTcp();
        if (g_udp_target_mode && g_capture_enabled) ScanTargetUdp();
        if (g_capture_enabled) ScanTargetIcmp();

        PrintTargetSummary();

        Sleep(POLL_INTERVAL_MS); // 200ms 轮询
    }

    WSACleanup();
    return 0;
}
