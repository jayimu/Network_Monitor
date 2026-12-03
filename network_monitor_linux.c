#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <pwd.h>
#include <locale.h>
#include <dirent.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/types.h>
#include <time.h>
#include <curl/curl.h>
#include <pcap.h>
#include <ifaddrs.h>
#include <pthread.h>

#define MAX_PATH 4096
#define MAX_CMDLINE 4096
#define MAX_PROC_NAME 256
#define MAX_IPS 32
#define DEFAULT_NOTIFY_INTERVAL 30   // 默认通知间隔（秒）
#define MAX_MESSAGE_SIZE 8192
#define MAX_FD_PATH 4096
#define MAX_DIRENT_NAME 256
#define DNS_RESOLVE_INTERVAL 5       // 域名DNS刷新间隔（秒）
#define MAX_SEEN_IPS 2048            // 全局模式下记录的远程IP上限

typedef struct {
    pid_t pid;
    pid_t ppid;
    char name[MAX_PROC_NAME];
    char path[MAX_PATH];
    char *cmdline;
    uid_t uid;
    char username[256];
} ProcessInfo;

typedef struct {
    char *data;
    size_t size;
} CurlBuffer;

typedef struct {
    int used;
    int is_udp;
    char remote_ip[INET_ADDRSTRLEN];
    char local_ip[INET_ADDRSTRLEN];
    unsigned short local_port;
    unsigned short remote_port;
    pid_t pid;
    char name[MAX_PROC_NAME];
    char path[MAX_PATH];
} SeenIpInfo;

volatile sig_atomic_t running = 1;
time_t last_notification = 0;
int notify_interval = DEFAULT_NOTIFY_INTERVAL;
char *webhook_url = NULL;
int silent_mode = 0;

SeenIpInfo seen_infos[MAX_SEEN_IPS] = {0};

void setup_locale() {
    setlocale(LC_ALL, "zh_CN.UTF-8");
    printf("\033[0m");
}

int check_root() {
    if (geteuid() != 0) {
        printf("需要root权限运行此程序\n");
        printf("请使用 sudo 运行\n");
        return 0;
    }
    return 1;
}

char* read_cmdline(pid_t pid) {
    char path[256];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    FILE *fp = fopen(path, "r");
    if (!fp) return NULL;

    char *cmdline = malloc(MAX_CMDLINE);
    if (!cmdline) {
        fclose(fp);
        return NULL;
    }

    size_t len = fread(cmdline, 1, MAX_CMDLINE - 1, fp);
    fclose(fp);

    if (len <= 0) {
        free(cmdline);
        return NULL;
    }

    cmdline[len] = '\0';
    return cmdline;
}

void read_exe_path(pid_t pid, char *path, size_t size) {
    char link_path[MAX_PATH];
    snprintf(link_path, sizeof(link_path), "/proc/%d/exe", pid);
    ssize_t len = readlink(link_path, path, size - 1);
    if (len > 0) {
        path[len] = '\0';
    } else {
        strncpy(path, "无法获取路径", size);
    }
}

void get_process_status(pid_t pid, ProcessInfo *info) {
    char path[MAX_PATH];
    char line[256];
    info->ppid = 0;

    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    if (f) {
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "Name:", 5) == 0) {
                sscanf(line, "Name: %255s", info->name);
            } else if (strncmp(line, "PPid:", 5) == 0) {
                sscanf(line, "PPid: %d", &info->ppid);
            } else if (strncmp(line, "Uid:", 4) == 0) {
                sscanf(line, "Uid: %d", &info->uid);
            }
        }
        fclose(f);

        struct passwd *pw = getpwuid(info->uid);
        if (pw) {
            strncpy(info->username, pw->pw_name, sizeof(info->username) - 1);
        } else {
            snprintf(info->username, sizeof(info->username), "%d", info->uid);
        }
    }
}

void get_process_info(pid_t pid, ProcessInfo *info) {
    memset(info, 0, sizeof(*info));
    info->pid = pid;
    get_process_status(pid, info);
    read_exe_path(pid, info->path, sizeof(info->path));
    info->cmdline = read_cmdline(pid);
}

void handle_sigint(int sig) {
    (void)sig;
    running = 0;
}

void init_curl_buffer(CurlBuffer *buf) {
    buf->data = malloc(1);
    buf->size = 0;
    if (buf->data) buf->data[0] = '\0';
}

/* 将消息转义为 JSON 安全字符串，处理 ", \, 换行等控制字符 */
static void escape_json_string(const char *input, char *output, size_t out_size) {
    size_t out_idx = 0;
    for (const char *p = input; *p && out_idx + 6 < out_size; ++p) {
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
                    /* 其他控制字符转为 \u00XX */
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

size_t curl_callback(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t realsize = size * nmemb;
    CurlBuffer *buf = (CurlBuffer *)userp;

    char *ptr = realloc(buf->data, buf->size + realsize + 1);
    if (!ptr) {
        printf("内存分配失败\n");
        return 0;
    }

    buf->data = ptr;
    memcpy(&(buf->data[buf->size]), contents, realsize);
    buf->size += realsize;
    buf->data[buf->size] = 0;
    return realsize;
}

void send_feishu_notification(const char *message) {
    if (!webhook_url || !message) return;

    time_t current_time = time(NULL);
    if (current_time - last_notification < notify_interval) return;

    CURL *curl = curl_easy_init();
    if (curl) {
        CurlBuffer buf;
        init_curl_buffer(&buf);

        char escaped_message[MAX_MESSAGE_SIZE * 2];
        escape_json_string(message, escaped_message, sizeof(escaped_message));

        char post_data[4096];
        snprintf(post_data, sizeof(post_data),
                 "{\"msg_type\":\"text\",\"content\":{\"text\":\"%s\"}}", escaped_message);

        struct curl_slist *headers = NULL;
        headers = curl_slist_append(headers, "Content-Type: application/json");

        curl_easy_setopt(curl, CURLOPT_URL, webhook_url);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, post_data);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_callback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&buf);

        CURLcode res = curl_easy_perform(curl);
        if (res != CURLE_OK) {
            fprintf(stderr, "发送飞书通知失败: %s\n", curl_easy_strerror(res));
        } else {
            long http_code = 0;
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
            if (http_code != 200) {
                fprintf(stderr, "发送飞书通知失败: HTTP %ld, 响应: %s\n",
                        http_code, buf.data ? buf.data : "(空响应)");
            } else {
                last_notification = current_time;
            }
        }

        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        free(buf.data);
    }
}

int resolve_domain(const char *domain, char *ip_list[], int max_ips) {
    struct addrinfo hints, *result, *rp;
    int ip_count = 0;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    int s = getaddrinfo(domain, NULL, &hints, &result);
    if (s != 0) {
        fprintf(stderr, "域名解析失败: %s\n", gai_strerror(s));
        return 0;
    }

    for (rp = result; rp != NULL && ip_count < max_ips; rp = rp->ai_next) {
        struct sockaddr_in *addr = (struct sockaddr_in *)rp->ai_addr;
        ip_list[ip_count] = strdup(inet_ntoa(addr->sin_addr));
        if (ip_list[ip_count]) {
            ip_count++;
        }
    }

    freeaddrinfo(result);
    return ip_count;
}

int is_valid_ip(const char *ip) {
    struct sockaddr_in sa;
    return inet_pton(AF_INET, ip, &(sa.sin_addr)) == 1;
}

/* 检查是否为 IPv4-mapped 或 IPv4-compatible 格式
 * 实际格式分析：
 * IPv4-mapped: 0000000000000000FFFF0000 + IPv4地址(8个十六进制字符)
 *              前16个字符全0，第17-20个字符为FFFF，第21-24个字符为0000，第25-32个字符为IPv4地址
 * IPv4-compatible: 000000000000000000000000 + IPv4地址(8个十六进制字符)
 *                  前24个字符全0，第25-32个字符为IPv4地址
 */
static int is_ipv4_mapped_format(const char *hex_addr) {
    if (!hex_addr || strlen(hex_addr) != 32) {
        return 0;
    }
    
    /* 检查前16个字符是否全为0 */
    int prefix_ok = 1;
    for (int i = 0; i < 16; i++) {
        if (hex_addr[i] != '0') {
            prefix_ok = 0;
            break;
        }
    }
    if (!prefix_ok) {
        return 0;
    }
    
    /* 检查是否为 IPv4-mapped 格式 (::ffff:xxxx) */
    /* 第17-20个字符（索引16-19）应该是 FFFF */
    int is_ffff = (hex_addr[16] == 'F' || hex_addr[16] == 'f') &&
                  (hex_addr[17] == 'F' || hex_addr[17] == 'f') &&
                  (hex_addr[18] == 'F' || hex_addr[18] == 'f') &&
                  (hex_addr[19] == 'F' || hex_addr[19] == 'f');
    
    if (is_ffff) {
        /* 第21-24个字符（索引20-23）应该是 0000 */
        int is_zero = (hex_addr[20] == '0') && (hex_addr[21] == '0') &&
                      (hex_addr[22] == '0') && (hex_addr[23] == '0');
        if (is_zero) {
            /* 第25-32个字符（索引24-31）是IPv4地址，不需要检查，直接返回1 */
            return 1;
        }
    }
    
    /* 检查是否为 IPv4-compatible 格式 (::xxxx) */
    /* 前24个字符全为0 */
    int all_zero = 1;
    for (int i = 0; i < 24; i++) {
        if (hex_addr[i] != '0') {
            all_zero = 0;
            break;
        }
    }
    if (all_zero) {
        /* 第25-32个字符（索引24-31）是IPv4地址 */
        return 1;
    }
    
    return 0;
}

/* 解析 /proc/net/tcp6 一行，提取 IPv4-mapped 或 IPv4-compatible 信息 */
int parse_tcp6_line(const char *line,
                   unsigned long *socket_inode,
                   char *local_ip, unsigned short *local_port,
                   char *remote_ip, unsigned short *remote_port) {
    if (!line || !socket_inode || !local_ip || !remote_ip ||
        !local_port || !remote_port) {
        return 0;
    }

    char local_hex[33], rem_hex[33];
    unsigned int local_port_hex = 0, remote_port_hex = 0;
    unsigned long inode = 0;

    int ret = sscanf(line,
                     "%*d: %32[0-9A-Fa-f]:%x %32[0-9A-Fa-f]:%x %*x %*x:%*x %*x:%*x %*x %*d %*d %lu",
                     local_hex, &local_port_hex,
                     rem_hex, &remote_port_hex,
                     &inode);
    if (ret != 5) {
        return 0;
    }

    if (strlen(local_hex) != 32 || strlen(rem_hex) != 32) {
        return 0;
    }

    /* 检查本地和远程地址是否为 IPv4-mapped 或 IPv4-compatible 格式 */
    int local_is_v4 = is_ipv4_mapped_format(local_hex);
    int remote_is_v4 = is_ipv4_mapped_format(rem_hex);
    
    /* 如果都不符合，尝试更宽松的检查：前24个字符全为0或f/F */
    if (!local_is_v4) {
        int all_zero_or_f = 1;
        for (int i = 0; i < 24; i++) {
            char c = local_hex[i];
            if (!(c == '0' || c == 'f' || c == 'F')) {
                all_zero_or_f = 0;
                break;
            }
        }
        if (all_zero_or_f) {
            local_is_v4 = 1;
        }
    }
    
    if (!remote_is_v4) {
        int all_zero_or_f = 1;
        for (int i = 0; i < 24; i++) {
            char c = rem_hex[i];
            if (!(c == '0' || c == 'f' || c == 'F')) {
                all_zero_or_f = 0;
                break;
            }
        }
        if (all_zero_or_f) {
            remote_is_v4 = 1;
        }
    }

    /* 至少有一个地址是 IPv4 格式才处理 */
    if (!local_is_v4 && !remote_is_v4) {
        return 0;
    }

    /* 提取 IPv4 地址（后8个十六进制字符，索引24-31）
     * /proc/net/tcp6 中的 IPv4 地址格式：4877A8C0 表示 192.168.119.72
     * 这个十六进制字符串是网络字节序（大端）的字符串表示
     * 需要手动解析每个字节，然后组合成网络字节序的整数
     */
    unsigned char local_bytes[4] = {0}, remote_bytes[4] = {0};
    
    /* 如果本地地址是 IPv4 格式，解析它 */
    if (local_is_v4) {
        int ret = sscanf(local_hex + 24, "%2hhx%2hhx%2hhx%2hhx", 
                         &local_bytes[0], &local_bytes[1], &local_bytes[2], &local_bytes[3]);
        if (ret != 4) {
            return 0;
        }
    }
    
    /* 如果远程地址是 IPv4 格式，解析它 */
    if (remote_is_v4) {
        int ret = sscanf(rem_hex + 24, "%2hhx%2hhx%2hhx%2hhx", 
                         &remote_bytes[0], &remote_bytes[1], &remote_bytes[2], &remote_bytes[3]);
        if (ret != 4) {
            return 0;
        }
    }

    /* 组合成网络字节序的整数 */
    struct in_addr addr_local, addr_remote;
    if (local_is_v4) {
        addr_local.s_addr = (local_bytes[0] << 24) | (local_bytes[1] << 16) | 
                            (local_bytes[2] << 8) | local_bytes[3];
        strncpy(local_ip, inet_ntoa(addr_local), INET_ADDRSTRLEN - 1);
        local_ip[INET_ADDRSTRLEN - 1] = '\0';
    } else {
        /* 如果本地地址不是 IPv4，设置为 0.0.0.0 */
        strncpy(local_ip, "0.0.0.0", INET_ADDRSTRLEN - 1);
        local_ip[INET_ADDRSTRLEN - 1] = '\0';
    }
    
    if (remote_is_v4) {
        addr_remote.s_addr = (remote_bytes[0] << 24) | (remote_bytes[1] << 16) | 
                             (remote_bytes[2] << 8) | remote_bytes[3];
        strncpy(remote_ip, inet_ntoa(addr_remote), INET_ADDRSTRLEN - 1);
        remote_ip[INET_ADDRSTRLEN - 1] = '\0';
    } else {
        /* 如果远程地址不是 IPv4，设置为 0.0.0.0 */
        strncpy(remote_ip, "0.0.0.0", INET_ADDRSTRLEN - 1);
        remote_ip[INET_ADDRSTRLEN - 1] = '\0';
    }

    *local_port  = (unsigned short)local_port_hex;
    *remote_port = (unsigned short)remote_port_hex;
    *socket_inode = inode;
    return 1;
}

/* 在单个 IPv4 连接表文件（/proc/net/tcp 或 /proc/net/udp）中按 inode 查找
 * /proc/net/udp 的每行格式与 /proc/net/tcp 完全一致，故复用同一套解析。
 * 对于未 connect 的 UDP socket，远程地址会解析为 0.0.0.0:0。
 */
static int lookup_inode_v4(const char *filepath, unsigned long inode,
                           char *local_ip, unsigned short *local_port,
                           char *remote_ip, unsigned short *remote_port) {
    FILE *f = fopen(filepath, "r");
    if (!f) return 0;

    int found = 0;
    char line[1024];
    if (fgets(line, sizeof(line), f)) { // 跳过标题行
        while (fgets(line, sizeof(line), f)) {
            unsigned long socket_inode;
            unsigned int rem_addr, local_addr;
            unsigned int local_port_hex, remote_port_hex;
            int ret = sscanf(line,
                             "%*d: %x:%x %x:%x %*x %*x:%*x %*x:%*x %*x %*d %*d %lu",
                             &local_addr, &local_port_hex,
                             &rem_addr, &remote_port_hex,
                             &socket_inode);
            if (ret == 5 && socket_inode == inode) {
                struct in_addr addr_local, addr_remote;
                addr_local.s_addr  = local_addr;
                addr_remote.s_addr = rem_addr;
                strncpy(local_ip, inet_ntoa(addr_local), INET_ADDRSTRLEN - 1);
                local_ip[INET_ADDRSTRLEN - 1] = '\0';
                strncpy(remote_ip, inet_ntoa(addr_remote), INET_ADDRSTRLEN - 1);
                remote_ip[INET_ADDRSTRLEN - 1] = '\0';
                *local_port  = (unsigned short)local_port_hex;
                *remote_port = (unsigned short)remote_port_hex;
                found = 1;
                break;
            }
        }
    }
    fclose(f);
    return found;
}

/* 在单个 IPv6 连接表文件（/proc/net/tcp6 或 /proc/net/udp6）中按 inode 查找
 * udp6 的每行格式与 tcp6 一致，复用 parse_tcp6_line。
 */
static int lookup_inode_v6(const char *filepath, unsigned long inode,
                           char *local_ip, unsigned short *local_port,
                           char *remote_ip, unsigned short *remote_port) {
    FILE *f = fopen(filepath, "r");
    if (!f) return 0;

    int found = 0;
    char line[256];
    if (fgets(line, sizeof(line), f)) { // 跳过标题行
        while (fgets(line, sizeof(line), f)) {
            unsigned long socket_inode6 = 0;
            char lip[INET_ADDRSTRLEN], rip[INET_ADDRSTRLEN];
            unsigned short lp = 0, rp = 0;
            if (parse_tcp6_line(line, &socket_inode6, lip, &lp, rip, &rp) &&
                socket_inode6 == inode) {
                strncpy(local_ip, lip, INET_ADDRSTRLEN - 1);
                local_ip[INET_ADDRSTRLEN - 1] = '\0';
                strncpy(remote_ip, rip, INET_ADDRSTRLEN - 1);
                remote_ip[INET_ADDRSTRLEN - 1] = '\0';
                *local_port  = lp;
                *remote_port = rp;
                found = 1;
                break;
            }
        }
    }
    fclose(f);
    return found;
}

/* 通过 inode 依次在 tcp、udp 及其 v6 表中获取 IPv4 信息
 * 这样既覆盖 TCP，也覆盖 UDP（已 connect 的 UDP 可拿到真实远程地址）。
 * is_udp 用于回传协议类型：命中 udp/udp6 表时置 1，否则置 0。
 */
int get_ipv4_from_inode(unsigned long inode,
                        char *local_ip, unsigned short *local_port,
                        char *remote_ip, unsigned short *remote_port,
                        int *is_udp) {
    if (lookup_inode_v4("/proc/net/tcp", inode,
                        local_ip, local_port, remote_ip, remote_port)) {
        if (is_udp) *is_udp = 0;
        return 1;
    }
    if (lookup_inode_v4("/proc/net/udp", inode,
                        local_ip, local_port, remote_ip, remote_port)) {
        if (is_udp) *is_udp = 1;
        return 1;
    }
    if (lookup_inode_v6("/proc/net/tcp6", inode,
                        local_ip, local_port, remote_ip, remote_port)) {
        if (is_udp) *is_udp = 0;
        return 1;
    }
    if (lookup_inode_v6("/proc/net/udp6", inode,
                        local_ip, local_port, remote_ip, remote_port)) {
        if (is_udp) *is_udp = 1;
        return 1;
    }
    return 0;
}

/* 记录首见远端IP的一条连接信息（全局模式）
 * 按远程IP+远程端口去重，而不是只按远程IP去重
 */
void add_seen_ip_info(const char *remote_ip,
                      const char *local_ip,
                      unsigned short local_port,
                      unsigned short remote_port,
                      pid_t pid,
                      const char *name,
                      const char *path,
                      int is_udp) {
    if (!remote_ip || !local_ip || !name || !path) return;
    /* 过滤掉 LISTEN 状态和本地回环地址 */
    if (strcmp(remote_ip, "0.0.0.0") == 0 || strcmp(remote_ip, "127.0.0.1") == 0)
        return;

    /* 按目标 IP 去重（忽略端口），同一远端 IP 只记录一条 */
    for (int i = 0; i < MAX_SEEN_IPS; i++) {
        if (seen_infos[i].used &&
            strcmp(seen_infos[i].remote_ip, remote_ip) == 0) {
            return;
        }
    }

    for (int i = 0; i < MAX_SEEN_IPS; i++) {
        if (!seen_infos[i].used) {
            SeenIpInfo *info = &seen_infos[i];
            info->used = 1;
            info->is_udp = is_udp;
            strncpy(info->remote_ip, remote_ip, sizeof(info->remote_ip) - 1);
            info->remote_ip[sizeof(info->remote_ip) - 1] = '\0';
            strncpy(info->local_ip, local_ip, sizeof(info->local_ip) - 1);
            info->local_ip[sizeof(info->local_ip) - 1] = '\0';
            info->local_port  = local_port;
            info->remote_port = remote_port;
            info->pid = pid;
            strncpy(info->name, name, sizeof(info->name) - 1);
            info->name[sizeof(info->name) - 1] = '\0';
            strncpy(info->path, path, sizeof(info->path) - 1);
            info->path[sizeof(info->path) - 1] = '\0';
            return;
        }
    }
}

/* =====================================================================
 * UDP 抓包监控（libpcap）
 * 连接表拿不到未 connect 的 UDP 远端 IP，改用抓包解析真实 IP 头。
 * 去重：按「远端 IP + 远端端口」逐行（每个 IP:端口 单独一行）。
 * ===================================================================== */
#define MAX_UDP_PEERS 512
#define MAX_UDP_PPEER_PORTS 16
#define MAX_LOCAL_IPS 64
#define MAX_PORT_PID 4096

typedef struct {
    int used;
    int proto;                    /* 0=UDP 1=ICMP */
    char remote_ip[INET_ADDRSTRLEN];
    unsigned short remote_port;   /* 单个远端端口：每个 IP:端口 单独一行（ICMP 为 0） */
    char local_ip[INET_ADDRSTRLEN]; /* 源地址（与 TCP 行对齐） */
    unsigned short local_ports[MAX_UDP_PPEER_PORTS];
    int local_port_cnt;
    pid_t pid;
    char name[MAX_PROC_NAME];
    char path[MAX_PATH];
    unsigned long count;
    unsigned long alerted;        /* 已告警到的包数，避免重复推送 */
    time_t last;
} UdpCapPeer;

typedef struct { char ip[INET_ADDRSTRLEN]; unsigned short port; pid_t pid; time_t seen; } PortPidEntry;
typedef struct { pcap_t *handle; int linktype; } CapCtx;

static UdpCapPeer g_udp_peers[MAX_UDP_PEERS];
static PortPidEntry g_port_pid_map[MAX_PORT_PID];
static int g_port_pid_cnt = 0;
static char g_local_ips[MAX_LOCAL_IPS][INET_ADDRSTRLEN];
static int g_local_ip_cnt = 0;
static pthread_mutex_t g_udp_mtx = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_cap_running = 0;
static int g_cap_enabled = 0;

/* TLS SNI 域名匹配：域名目标的实际对端(边缘)IP 集合 */
#define MAX_SNI_IPS 256
static char g_target_domain_str[256] = {0};
static char g_sni_ips[MAX_SNI_IPS][INET_ADDRSTRLEN];
static int  g_sni_ip_cnt = 0;
static pthread_mutex_t g_sni_mtx = PTHREAD_MUTEX_INITIALIZER;

static void collect_local_ips(void) {
    g_local_ip_cnt = 0;
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0) return;
    for (struct ifaddrs *p = ifa; p && g_local_ip_cnt < MAX_LOCAL_IPS; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        struct sockaddr_in *sa = (struct sockaddr_in *)p->ifa_addr;
        inet_ntop(AF_INET, &sa->sin_addr, g_local_ips[g_local_ip_cnt], INET_ADDRSTRLEN);
        g_local_ip_cnt++;
    }
    freeifaddrs(ifa);
}

static int is_local_ip(const char *ip) {
    for (int i = 0; i < g_local_ip_cnt; i++)
        if (strcmp(g_local_ips[i], ip) == 0) return 1;
    return 0;
}

static int is_noise_peer(const char *ip) {
    unsigned int a, b, c, d;
    if (sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 1;
    if (a == 0) return 1;                                /* 0.0.0.0 */
    if (a == 127) return 1;                              /* 回环 */
    if (a >= 224 && a <= 239) return 1;                  /* 组播 */
    if (a == 255 && b == 255 && c == 255 && d == 255) return 1; /* 广播 */
    if (a == 169 && b == 254) return 1;                  /* 链路本地 */
    if (d == 255 || d == 0) return 1;                    /* 子网广播/网络地址 */
    return 0;
}

/* 记录 本地 IP:端口 -> PID（由全局模式遍历 fd 时调用）
 * 带时间戳：端口被别的进程复用后，旧映射会自然过期，避免错误归因。 */
static void record_port_pid(const char *ip, unsigned short port, pid_t pid) {
    if (!ip) return;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_udp_mtx);
    for (int i = 0; i < g_port_pid_cnt; i++) {
        if (g_port_pid_map[i].port == port && strcmp(g_port_pid_map[i].ip, ip) == 0) {
            g_port_pid_map[i].pid = pid;
            g_port_pid_map[i].seen = now;
            pthread_mutex_unlock(&g_udp_mtx);
            return;
        }
    }
    if (g_port_pid_cnt < MAX_PORT_PID) {
        strncpy(g_port_pid_map[g_port_pid_cnt].ip, ip, INET_ADDRSTRLEN - 1);
        g_port_pid_map[g_port_pid_cnt].ip[INET_ADDRSTRLEN - 1] = '\0';
        g_port_pid_map[g_port_pid_cnt].port = port;
        g_port_pid_map[g_port_pid_cnt].pid = pid;
        g_port_pid_map[g_port_pid_cnt].seen = now;
        g_port_pid_cnt++;
    } else {
        /* 表满：覆盖最旧的一条 */
        int oldest = 0;
        for (int i = 1; i < g_port_pid_cnt; i++) {
            if (g_port_pid_map[i].seen < g_port_pid_map[oldest].seen) oldest = i;
        }
        strncpy(g_port_pid_map[oldest].ip, ip, INET_ADDRSTRLEN - 1);
        g_port_pid_map[oldest].ip[INET_ADDRSTRLEN - 1] = '\0';
        g_port_pid_map[oldest].port = port;
        g_port_pid_map[oldest].pid = pid;
        g_port_pid_map[oldest].seen = now;
    }
    pthread_mutex_unlock(&g_udp_mtx);
}

/* 本地端点 -> PID：先精确匹配本地 IP，再按端口兜底；超过 10 秒未刷新的条目不采信 */
static pid_t lookup_port_pid(const char *ip, unsigned short port) {
    pid_t pid = 0;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_udp_mtx);
    for (int pass = 0; pass < 2 && pid == 0; pass++) {
        for (int i = 0; i < g_port_pid_cnt; i++) {
            if (g_port_pid_map[i].port != port) continue;
            if ((now - g_port_pid_map[i].seen) > 10) continue;      /* 过期映射不采信 */
            if (pass == 0 && (!ip || strcmp(g_port_pid_map[i].ip, ip) != 0)) continue;
            if (g_port_pid_map[i].pid != 0) { pid = g_port_pid_map[i].pid; break; }
        }
    }
    pthread_mutex_unlock(&g_udp_mtx);
    return pid;
}

/* 按「远端 IP + 远端端口」逐行记录一条 UDP 外联（每个 IP:端口 单独一行） */
static void add_udp_peer(const char *remote_ip, unsigned short remote_port,
                         const char *local_ip, unsigned short local_port, pid_t pid, int proto) {
    int is_new = 0;
    int need_resolve = 0;
    pid_t need_pid = 0;
    pthread_mutex_lock(&g_udp_mtx);
    int idx = -1;
    for (int i = 0; i < MAX_UDP_PEERS; i++) {
        if (g_udp_peers[i].used && g_udp_peers[i].proto == proto &&
            strcmp(g_udp_peers[i].remote_ip, remote_ip) == 0 &&
            g_udp_peers[i].remote_port == remote_port) { idx = i; break; }
    }
    if (idx < 0) {
        for (int i = 0; i < MAX_UDP_PEERS; i++) { if (!g_udp_peers[i].used) { idx = i; break; } }
        if (idx >= 0) {
            UdpCapPeer *e = &g_udp_peers[idx];
            memset(e, 0, sizeof(*e));
            e->used = 1;
            e->proto = proto;
            strncpy(e->remote_ip, remote_ip, sizeof(e->remote_ip) - 1);
            e->remote_ip[sizeof(e->remote_ip) - 1] = '\0';
            e->remote_port = remote_port;
            if (local_ip) {
                strncpy(e->local_ip, local_ip, sizeof(e->local_ip) - 1);
                e->local_ip[sizeof(e->local_ip) - 1] = '\0';
            }
            if (local_port != 0) e->local_ports[e->local_port_cnt++] = local_port;
            e->pid = pid;
            e->count = 1;
            e->last = time(NULL);
            strncpy(e->name, "未知进程", sizeof(e->name) - 1);
            strncpy(e->path, "无法获取路径", sizeof(e->path) - 1);
            is_new = 1;
            need_pid = pid;
            if (pid <= 0 && proto == 0) need_resolve = 1;   /* UDP 首次没归因到，标记等后续补（ICMP 无端口无法归因） */
        }
    } else {
        UdpCapPeer *e = &g_udp_peers[idx];
        int dup = 0;
        for (int k = 0; k < e->local_port_cnt; k++) if (e->local_ports[k] == local_port) { dup = 1; break; }
        if (!dup && local_port != 0 && e->local_port_cnt < MAX_UDP_PPEER_PORTS) e->local_ports[e->local_port_cnt++] = local_port;
        if (e->local_ip[0] == '\0' && local_ip) {
            strncpy(e->local_ip, local_ip, sizeof(e->local_ip) - 1);
            e->local_ip[sizeof(e->local_ip) - 1] = '\0';
        }
        if (e->pid <= 0 && pid > 0) { e->pid = pid; need_pid = pid; need_resolve = 1; }
        e->count++;
        e->last = time(NULL);
    }
    pthread_mutex_unlock(&g_udp_mtx);
    if (idx < 0) return;

    /* 新目标 / 迟到归因：在锁外反查进程信息（避免长时间持锁） */
    if (is_new || need_resolve) {
        char name[MAX_PROC_NAME] = "未知进程";
        char path[MAX_PATH] = "无法获取路径";
        if (need_pid > 0) {
            ProcessInfo pi;
            get_process_info(need_pid, &pi);
            strncpy(name, pi.name, sizeof(name) - 1); name[sizeof(name) - 1] = '\0';
            strncpy(path, pi.path, sizeof(path) - 1); path[sizeof(path) - 1] = '\0';
            if (pi.cmdline) free(pi.cmdline);
        }
        if (need_pid > 0) {
            pthread_mutex_lock(&g_udp_mtx);
            UdpCapPeer *e = &g_udp_peers[idx];
            strncpy(e->name, name, sizeof(e->name) - 1); e->name[sizeof(e->name) - 1] = '\0';
            strncpy(e->path, path, sizeof(e->path) - 1); e->path[sizeof(e->path) - 1] = '\0';
            pthread_mutex_unlock(&g_udp_mtx);
        }
    }
}

/* 大小写无关比较 */
static int ci_equal(const char *a, const char *b) {
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return 0;
        a++; b++;
    }
    return (*a == '\0' && *b == '\0');
}

/* SNI 与目标域名匹配：相等 或 以 “.域名” 结尾 */
static int DomainMatch(const char *sni, const char *domain) {
    if (!sni || !domain || !sni[0] || !domain[0]) return 0;
    size_t ls = strlen(sni), ld = strlen(domain);
    if (ls == ld) return ci_equal(sni, domain);
    if (ls > ld && sni[ls - ld - 1] == '.') return ci_equal(sni + (ls - ld), domain);
    return 0;
}

/* 从 TCP 载荷解析 TLS ClientHello 的 server_name(SNI) */
static int ParseClientHelloSni(const unsigned char *p, int len, char *out, size_t outsz) {
    if (!p || len < 6 || outsz == 0) return 0;
    if (p[0] != 0x16) return 0;
    int rec_len = (p[3] << 8) | p[4];
    const unsigned char *d = p + 5;
    int dlen = rec_len;
    if (dlen > len - 5) dlen = len - 5;
    if (dlen < 4 || d[0] != 0x01) return 0;
    int pos = 4;
    if (pos + 2 + 32 > dlen) return 0;
    pos += 2 + 32;
    if (pos + 1 > dlen) return 0;
    pos += 1 + d[pos];
    if (pos + 2 > dlen) return 0;
    pos += 2 + ((d[pos] << 8) | d[pos + 1]);
    if (pos + 1 > dlen) return 0;
    pos += 1 + d[pos];
    if (pos + 2 > dlen) return 0;
    int ext_total = (d[pos] << 8) | d[pos + 1];
    pos += 2;
    int end = pos + ext_total;
    if (end > dlen) end = dlen;
    while (pos + 4 <= end) {
        int etype = (d[pos] << 8) | d[pos + 1];
        int elen = (d[pos + 2] << 8) | d[pos + 3];
        pos += 4;
        if (etype == 0x0000) {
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

/* 把 SNI 命中的对端(边缘)IP 并入目标集合（去重、带锁，供抓包线程调用） */
static void add_sni_ip(const char *ip) {
    if (!ip || !ip[0]) return;
    pthread_mutex_lock(&g_sni_mtx);
    for (int i = 0; i < g_sni_ip_cnt; i++) {
        if (strcmp(g_sni_ips[i], ip) == 0) { pthread_mutex_unlock(&g_sni_mtx); return; }
    }
    if (g_sni_ip_cnt < MAX_SNI_IPS) {
        strncpy(g_sni_ips[g_sni_ip_cnt], ip, INET_ADDRSTRLEN - 1);
        g_sni_ips[g_sni_ip_cnt][INET_ADDRSTRLEN - 1] = '\0';
        g_sni_ip_cnt++;
    }
    pthread_mutex_unlock(&g_sni_mtx);
}

/* 解析链路层，提取 IPv4/UDP 五元组（ICMP 时端口为 0，proto 置 1） */
static int parse_ipv4_udp(const unsigned char *pkt, unsigned int caplen, int linktype,
                          char *src, char *dst, unsigned short *sport, unsigned short *dport,
                          int *proto, const unsigned char **payload, int *plen) {
    unsigned int off = 0;
    unsigned short ethertype = 0;
    if (linktype == DLT_EN10MB) {
        if (caplen < 14) return 0;
        ethertype = (pkt[12] << 8) | pkt[13];
        off = 14;
        if (ethertype == 0x8100) {
            if (caplen < 18) return 0;
            ethertype = (pkt[16] << 8) | pkt[17];
            off = 18;
        }
        if (ethertype != 0x0800) return 0;
    } else if (linktype == DLT_LINUX_SLL) {
        if (caplen < 16) return 0;
        ethertype = (pkt[14] << 8) | pkt[15];
        off = 16;
        if (ethertype != 0x0800) return 0;
    } else if (linktype == DLT_NULL) {
        off = 4;
    } else if (linktype == DLT_RAW) {
        off = 0;
    } else {
        return 0;
    }
    if (caplen < off + 20) return 0;
    const unsigned char *ip = pkt + off;
    if ((ip[0] >> 4) != 4) return 0;
    int ihl = (ip[0] & 0x0f) * 4;
    if (ihl < 20) return 0;
    unsigned char l4 = ip[9];
    if (l4 != 17 && l4 != 1 && l4 != 6) return 0; /* UDP / ICMP / TCP */
    snprintf(src, INET_ADDRSTRLEN, "%u.%u.%u.%u", ip[12], ip[13], ip[14], ip[15]);
    snprintf(dst, INET_ADDRSTRLEN, "%u.%u.%u.%u", ip[16], ip[17], ip[18], ip[19]);
    if (payload) *payload = NULL;
    if (plen) *plen = 0;
    if (l4 == 1) {              /* ICMP：无端口 */
        *sport = 0; *dport = 0;
        if (proto) *proto = 1;
        return 1;
    }
    if (l4 == 6) {              /* TCP：给出载荷供 SNI 解析 */
        if (caplen < off + (unsigned)ihl + 20) return 0;
        const unsigned char *tcp = ip + ihl;
        *sport = (tcp[0] << 8) | tcp[1];
        *dport = (tcp[2] << 8) | tcp[3];
        int thl = (tcp[12] >> 4) * 4;
        if (thl < 20) thl = 20;
        if (caplen < off + (unsigned)ihl + (unsigned)thl) return 0;
        if (payload) *payload = tcp + thl;
        if (plen) *plen = (int)(caplen - off - ihl - thl);
        if (proto) *proto = 2;
        return 1;
    }
    if (caplen < off + (unsigned)ihl + 8) return 0;
    const unsigned char *udp = ip + ihl;
    *sport = (udp[0] << 8) | udp[1];
    *dport = (udp[2] << 8) | udp[3];
    if (proto) *proto = 0;
    return 1;
}

static void process_udp_packet(CapCtx *ctx, const struct pcap_pkthdr *hdr, const u_char *data) {
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    unsigned short sp, dp;
    int proto = 0;
    const unsigned char *l4payload = NULL;
    int plen = 0;
    if (!parse_ipv4_udp(data, hdr->caplen, ctx->linktype, src, dst, &sp, &dp,
                        &proto, &l4payload, &plen)) return;

    char remote[INET_ADDRSTRLEN];
    char local[INET_ADDRSTRLEN];
    unsigned short local_port, remote_port;
    int outbound;
    if (is_local_ip(src)) {
        outbound = 1;
        strncpy(remote, dst, sizeof(remote) - 1); remote[sizeof(remote) - 1] = '\0';
        strncpy(local, src, sizeof(local) - 1); local[sizeof(local) - 1] = '\0';
        local_port = sp; remote_port = dp;
    } else if (is_local_ip(dst)) {
        outbound = 0;
        strncpy(remote, src, sizeof(remote) - 1); remote[sizeof(remote) - 1] = '\0';
        strncpy(local, dst, sizeof(local) - 1); local[sizeof(local) - 1] = '\0';
        local_port = dp; remote_port = sp;
    } else {
        return;
    }
    if (is_noise_peer(remote)) return;

    if (proto == 2) {   /* TCP：仅解析出站 443 的 TLS ClientHello SNI，按域名命中 */
        if (g_target_domain_str[0] && outbound && remote_port == 443 && l4payload && plen > 0) {
            char sni[256];
            if (ParseClientHelloSni(l4payload, plen, sni, sizeof(sni)) &&
                DomainMatch(sni, g_target_domain_str)) {
                add_sni_ip(remote);
            }
        }
        return;
    }

    pid_t pid = 0;
    if (proto == 0) pid = lookup_port_pid(local, local_port);   /* ICMP 无端口，无法归因进程 */
    add_udp_peer(remote, remote_port, local, local_port, pid, proto);
}

static void *cap_thread(void *arg) {
    CapCtx *ctx = (CapCtx *)arg;
    while (g_cap_running) {
        struct pcap_pkthdr *hdr = NULL;
        const u_char *data = NULL;
        int r = pcap_next_ex(ctx->handle, &hdr, &data);
        if (r == 1) {
            if (hdr && data) process_udp_packet(ctx, hdr, data);
        } else if (r == 0) {
            /* 超时，继续 */
        } else {
            break;
        }
    }
    return NULL;
}

static void setup_udp_capture(void) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t *devs = NULL;
    if (pcap_findalldevs(&devs, errbuf) == -1) {
        printf("[UDP抓包] 枚举网卡失败: %s\n", errbuf);
        return;
    }
    collect_local_ips();
    g_cap_running = 1;
    int opened = 0;
    for (pcap_if_t *d = devs; d; d = d->next) {
        if (!d->name) continue;
        pcap_t *h = pcap_open_live(d->name, 65536, 1, 200, errbuf);
        if (!h) continue;
        struct bpf_program fp;
        if (pcap_compile(h, &fp, "udp or icmp or (tcp port 443)", 1, PCAP_NETMASK_UNKNOWN) == 0) {
            pcap_setfilter(h, &fp);
            pcap_freecode(&fp);
        }
        CapCtx *ctx = (CapCtx *)malloc(sizeof(CapCtx));
        if (!ctx) { pcap_close(h); continue; }
        ctx->handle = h;
        ctx->linktype = pcap_datalink(h);
        pthread_t t;
        if (pthread_create(&t, NULL, cap_thread, ctx) == 0) {
            pthread_detach(t);
            opened++;
        } else {
            pcap_close(h);
            free(ctx);
        }
    }
    pcap_freealldevs(devs);
    if (opened > 0) {
        g_cap_enabled = 1;
        printf("[UDP抓包] 已开始抓包（%d 个网卡），UDP 外联将显示真实远端 IP。\n", opened);
    } else {
        printf("[UDP抓包] 未打开任何网卡（可能权限不足或未安装 libpcap）。\n");
    }
}

/* 打印抓包得到的 UDP 外联：行格式与 TCP 完全一致（协议 源:端口 -> 目的:端口 PID 名称 路径） */
static void print_udp_peers(void) {
    if (!g_cap_enabled) return;
    pthread_mutex_lock(&g_udp_mtx);
    int cnt = 0;
    for (int i = 0; i < MAX_UDP_PEERS; i++) if (g_udp_peers[i].used) cnt++;
    if (cnt == 0) { pthread_mutex_unlock(&g_udp_mtx); return; }
    printf("\nUDP 抓包外联（真实对端，列格式与上表一致）:\n");
    for (int i = 0; i < MAX_UDP_PEERS; i++) {
        UdpCapPeer *e = &g_udp_peers[i];
        if (!e->used) continue;

        /* 迟到归因：短命 socket 首次抓到时可能查不到 PID，这里按最新端点表再补一次（ICMP 无端口跳过） */
        if (e->proto == 0 && e->pid <= 0 && e->local_ip[0] != '\0') {
            unsigned short lp0 = e->local_port_cnt > 0 ? e->local_ports[0] : 0;
            pid_t pid = lookup_port_pid(e->local_ip, lp0);
            if (pid > 0) {
                ProcessInfo pi;
                get_process_info(pid, &pi);
                e->pid = pid;
                strncpy(e->name, pi.name, sizeof(e->name) - 1); e->name[sizeof(e->name) - 1] = '\0';
                strncpy(e->path, pi.path, sizeof(e->path) - 1); e->path[sizeof(e->path) - 1] = '\0';
                if (pi.cmdline) free(pi.cmdline);
            }
        }

        if (e->proto == 1) {   /* ICMP：无端口 */
            printf("%-4s %-15s %-5s -> %-15s %-8s %-6d %-25s %-60s\n",
                   "ICMP",
                   e->local_ip[0] ? e->local_ip : "-",
                   "-",
                   e->remote_ip,
                   "-",
                   (int)e->pid,
                   e->name,
                   e->path);
        } else {
            printf("%-4s %-15s %-5u -> %-15s %-8u %-6d %-25s %-60s\n",
                   "UDP",
                   e->local_ip[0] ? e->local_ip : "0.0.0.0",
                   (unsigned)(e->local_port_cnt > 0 ? e->local_ports[0] : 0),
                   e->remote_ip,
                   (unsigned)e->remote_port,
                   (int)e->pid,
                   e->name,
                   e->path);
        }
    }
    pthread_mutex_unlock(&g_udp_mtx);
}

/* 通配符 IP 匹配（如 115.*.*.134 / 115.*.*.*） */
static int wildcard_match_ip(const char *pattern, const char *ip) {
    if (!pattern || !ip) return 0;
    int pi = 0, po = 0, ii = 0, io = 0;
    while (pattern[pi] && ip[ii]) {
        while (pattern[pi] == '.') pi++;
        while (ip[ii] == '.') ii++;
        if (!pattern[pi] || !ip[ii]) break;
        /* 取一段 */
        char pseg[8] = {0}, iseg[8] = {0};
        po = 0;
        while (pattern[pi] && pattern[pi] != '.' && po < 7) pseg[po++] = pattern[pi++];
        pseg[po] = '\0';
        io = 0;
        while (ip[ii] && ip[ii] != '.' && io < 7) iseg[io++] = ip[ii++];
        iseg[io] = '\0';
        if (pseg[0] == '*') continue;          /* * 匹配任意段 */
        if (strcmp(pseg, iseg) != 0) return 0;
    }
    return 1;
}

/* 目标匹配：命中返回对应的目标串，未命中返回 NULL */
static const char *match_target(const char *remote_ip, const char *ip_list[], int ip_count,
                                int is_wildcard, const char *pattern) {
    if (!remote_ip || !remote_ip[0]) return NULL;
    if (is_wildcard) return wildcard_match_ip(pattern, remote_ip) ? pattern : NULL;
    for (int i = 0; i < ip_count; i++) {
        if (ip_list[i] && strcmp(remote_ip, ip_list[i]) == 0) return ip_list[i];
    }
    /* 域名目标的 SNI 扩展 IP（CDN 边缘 IP，与解析 IP 不同也能命中） */
    if (g_target_domain_str[0]) {
        pthread_mutex_lock(&g_sni_mtx);
        for (int i = 0; i < g_sni_ip_cnt; i++) {
            if (strcmp(remote_ip, g_sni_ips[i]) == 0) {
                pthread_mutex_unlock(&g_sni_mtx);
                return g_target_domain_str;
            }
        }
        pthread_mutex_unlock(&g_sni_mtx);
    }
    return NULL;
}

/* =====================================================================
 * 飞书推送限流：按「远端 IP」窗口去重 + 计数
 * 同一 IP 在窗口（默认 60 秒，-n 可调）内只推一次；窗口内其余命中只计数，
 * 下一次推送把「本窗口累计命中 N 次」一起带出。-s 仍作为全局最小发送间隔。
 * ===================================================================== */
#define MAX_NOTIFY_KEYS 256

typedef struct {
    int used;
    char ip[INET_ADDRSTRLEN];
    time_t window_start;        /* 0 = 该 IP 首次出现 */
    unsigned long hits;         /* 本窗口累计命中（含被抑制的） */
    unsigned long sent;         /* 该 IP 累计推送次数 */
} NotifyKey;

static NotifyKey g_notify_keys[MAX_NOTIFY_KEYS];
static int notify_window = 60;                          /* -n 秒 */
static unsigned long g_notify_suppressed = 0;

/* 返回 1 = 本次应推送；*window_hits 输出本窗口累计命中次数
 * count_only=1 时只累计计数，不消耗窗口（用于全局 -s 节流期） */
static int notify_gate(const char *remote_ip, unsigned long *window_hits,
                       unsigned long *sent_total, int count_only) {
    if (window_hits) *window_hits = 0;
    if (sent_total) *sent_total = 0;
    if (!remote_ip || !remote_ip[0]) return 1;

    time_t now = time(NULL);
    NotifyKey *k = NULL;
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
            time_t oldest = 0;
            int victim = 0;
            for (int i = 0; i < MAX_NOTIFY_KEYS; i++) {
                if (i == 0 || g_notify_keys[i].window_start < oldest) {
                    oldest = g_notify_keys[i].window_start;
                    victim = i;
                }
            }
            k = &g_notify_keys[victim];
        }
        memset(k, 0, sizeof(*k));
        k->used = 1;
        strncpy(k->ip, remote_ip, INET_ADDRSTRLEN - 1);
        k->window_start = 0;
    }

    k->hits++;
    if (window_hits) *window_hits = k->hits;
    if (sent_total) *sent_total = k->sent;

    if (count_only) return 0;                     /* 全局节流期：只记账 */
    if (k->window_start == 0 || (now - k->window_start) >= notify_window) {
        if (window_hits) *window_hits = k->hits;
        k->window_start = now;
        k->hits = 0;
        k->sent++;
        if (sent_total) *sent_total = k->sent;
        return 1;
    }

    g_notify_suppressed++;
    return 0;
}

void print_usage(const char *program_name) {
    printf("用法:\n");
    printf("  -t <IP/通配符IP>  监控指定IPv4，如 115.120.245.134 或 115.*.*.134\n");
    printf("  -d <域名>         监控指定域名（自动解析并刷新）\n");
    printf("  -a <秒>           全局监控模式，前台刷新间隔\n");
    printf("  -w <webhook_url>  飞书 webhook 地址\n");
    printf("  -n <秒>           同一目标 IP 的飞书推送间隔，默认60秒（窗口内只计数不重推）\n");
    printf("  -s <秒>           全局最小发送间隔，默认30秒（0=不限制）\n");
    printf("  -q                静默模式，减少输出\n");
    printf("  -h                显示帮助\n");
    printf("\n目标模式（-t/-d）同时监控 TCP 与 UDP；UDP 中的未 connect 外联依赖 libpcap 抓包（需 root）。\n");
}

int main(int argc, char *argv[]) {
    setup_locale();

    if (!check_root()) return 1;

    int opt;
    char *target = NULL;
    int is_domain = 0;
    int is_wildcard = 0;
    int monitor_all = 0;
    int print_interval = 5;
    char *ip_list[MAX_IPS] = {NULL};
    int ip_count = 0;

    while ((opt = getopt(argc, argv, "t:d:w:s:n:a:qh")) != -1) {
        switch (opt) {
            case 't':
                if (target) {
                    printf("错误: 不能同时使用 -t 和 -d 参数\n");
                    return 1;
                }
                target = optarg;
                is_domain = 0;
                /* 校验 IPv4 或通配符 IPv4（如 115.*.*.134） */
                {
                    int parts = 0, has_wild = 0, ok = 1;
                    const char *p = target;
                    while (*p && parts < 4) {
                        if (*p == '*') {
                            has_wild = 1;
                            p++;
                            if (*p == '.' || *p == '\0') {
                                parts++;
                                if (*p == '.') p++;
                            } else { ok = 0; break; }
                        } else if (isdigit((unsigned char)*p)) {
                            int num = 0;
                            while (isdigit((unsigned char)*p)) {
                                num = num * 10 + (*p - '0');
                                if (num > 255) { ok = 0; break; }
                                p++;
                            }
                            if (!ok) break;
                            parts++;
                            if (*p == '.') p++;
                        } else { ok = 0; break; }
                    }
                    if (!ok || parts != 4) {
                        printf("错误: %s 不是有效的IPv4或通配符IP（示例 115.*.*.134 或 115.*.*.*）\n", target);
                        return 1;
                    }
                    if (has_wild) is_wildcard = 1;
                }
                break;
            case 'd':
                if (target) {
                    printf("错误: 不能同时使用 -t 和 -d 参数\n");
                    return 1;
                }
                if (is_valid_ip(optarg)) {
                    printf("错误: %s 是IP地址,请使用 -t 参数\n", optarg);
                    return 1;
                }
                target = optarg;
                is_domain = 1;
                break;
            case 'w':
                webhook_url = optarg;
                break;
            case 's':
                notify_interval = atoi(optarg);
                if (notify_interval < 0) {
                    printf("错误: 通知间隔不能为负\n");
                    return 1;
                }
                break;
            case 'n':
                notify_window = atoi(optarg);
                if (notify_window <= 0) {
                    printf("错误: 同一 IP 推送窗口必须大于0\n");
                    return 1;
                }
                break;
            case 'a':
                if (target) {
                    printf("错误: -a 不能与 -t 或 -d 同时使用\n");
                    return 1;
                }
                monitor_all = 1;
                print_interval = atoi(optarg);
                if (print_interval <= 0) {
                    printf("错误: -a 后面的秒数必须大于0\n");
                    return 1;
                }
                break;
            case 'q':
                silent_mode = 1;
                break;
            case 'h':
            default:
                print_usage(argv[0]);
                return 1;
        }
    }

    if (!monitor_all) {
        if (!target) {
            printf("错误: 必须指定目标IP(-t)或域名(-d)，或使用 -a <秒> 进入全局模式\n");
            print_usage(argv[0]);
            return 1;
        }
    }

    // 目标模式：准备 IP 列表
    if (!monitor_all) {
        if (!is_domain) {
            /* 目标 IP 或通配符 IP */
            ip_list[0] = strdup(target);
            ip_count = 1;
        } else {
            ip_count = resolve_domain(target, ip_list, MAX_IPS);
            if (ip_count <= 0) {
                printf("错误: 无法解析域名 %s\n", target);
                return 1;
            }
            printf("域名 %s 解析结果:\n", target);
            for (int i = 0; i < ip_count; i++) {
                printf("- %s\n", ip_list[i]);
            }
            /* 记录域名，供抓包线程按 SNI 命中 CDN 边缘 IP */
            strncpy(g_target_domain_str, target, sizeof(g_target_domain_str) - 1);
            g_target_domain_str[sizeof(g_target_domain_str) - 1] = '\0';
        }
    }

    signal(SIGINT, handle_sigint);

    /* 全局模式：-a */
    if (monitor_all) {
        printf("\n实时统计本机所有 IPv4 连接状态（按远程IP去重，只打印首见连接信息）\n");
        setup_udp_capture();
        time_t last_print = time(NULL);

        while (running) {
            DIR *proc_dir = opendir("/proc");
            if (!proc_dir) {
                usleep(100000);
                continue;
            }

            struct dirent *entry;
            while ((entry = readdir(proc_dir)) != NULL) {
                if (!isdigit(entry->d_name[0])) continue;

                pid_t pid = atoi(entry->d_name);
                char path[MAX_PATH];
                snprintf(path, sizeof(path), "/proc/%d/fd", pid);
                DIR *fd_dir = opendir(path);
                if (!fd_dir) continue;

                struct dirent *fd_entry;
                while ((fd_entry = readdir(fd_dir)) != NULL) {
                    if (!isdigit(fd_entry->d_name[0])) continue;

                    char fd_path[MAX_FD_PATH];
                    char sock_path[MAX_PATH];
                    snprintf(fd_path, sizeof(fd_path), "%s/%s", path, fd_entry->d_name);
                    ssize_t len = readlink(fd_path, sock_path, sizeof(sock_path) - 1);
                    if (len < 0) continue;
                    sock_path[len] = '\0';

                    if (strncmp(sock_path, "socket:", 7) == 0) {
                        unsigned long inode = 0;
                        sscanf(sock_path, "socket:[%lu]", &inode);

                        char local_ip[INET_ADDRSTRLEN];
                        char remote_ip[INET_ADDRSTRLEN];
                        unsigned short local_port = 0, remote_port = 0;
                        int is_udp = 0;

                        if (get_ipv4_from_inode(inode, local_ip, &local_port,
                                                remote_ip, &remote_port, &is_udp)) {
                            if (is_udp) record_port_pid(local_ip, local_port, pid);
                            ProcessInfo info;
                            get_process_info(pid, &info);
                            add_seen_ip_info(remote_ip,
                                             local_ip,
                                             local_port,
                                             remote_port,
                                             pid,
                                             info.name,
                                             info.path,
                                             is_udp);
                            if (info.cmdline) free(info.cmdline);
                        }
                    }
                }
                closedir(fd_dir);
            }
            closedir(proc_dir);

            time_t now = time(NULL);
            if (now - last_print >= print_interval) {
                printf("\033[2J\033[H");
                printf("采集方式: TCP=/proc/net/tcp(inode→fd→PID) | UDP=端点表 + libpcap 抓包(真实对端)\n");
                printf("协议 源地址           源端口 -> 目的地址         目的端口 PID    进程名称                    进程路径\n");
                printf("---------------------------------------------------------------------------------------------------------------\n");
                for (int i = 0; i < MAX_SEEN_IPS; i++) {
                    if (!seen_infos[i].used) continue;
                    /* 未 connect 的 UDP socket 拿不到对端：目的地址显示 *:0，避免误解为真实 0.0.0.0 */
                    int remote_unknown = (seen_infos[i].is_udp &&
                                          strcmp(seen_infos[i].remote_ip, "0.0.0.0") == 0 &&
                                          seen_infos[i].remote_port == 0);
                    printf("%-4s %-15s %-5u -> %-15s %-8u %-6d %-25s %-60s\n",
                           seen_infos[i].is_udp ? "UDP" : "TCP",
                           seen_infos[i].local_ip,
                           seen_infos[i].local_port,
                           remote_unknown ? "*" : seen_infos[i].remote_ip,
                           seen_infos[i].remote_port,
                           seen_infos[i].pid,
                           seen_infos[i].name,
                           seen_infos[i].path);
                }
                print_udp_peers();
                printf("\n按 Ctrl+C 停止监控...\n");
                last_print = now;
            }

            usleep(100000);
        }

        g_cap_running = 0;
        printf("\n停止监控\n");
        return 0;
    }

    /* 目标模式：按 IP/域名 */
    printf("\n开始监控以下IP地址:\n");
    for (int i = 0; i < ip_count; i++) {
        printf("- %s\n", ip_list[i]);
    }
    printf("\n使用Ctrl+C停止监控\n");
    printf("==========================================\n");

    /* 目标模式也要开抓包：未 connect 的 UDP 只有抓包能拿到对端，/proc 只能看到 0.0.0.0 */
    setup_udp_capture();
    if (g_cap_enabled) {
        printf("[UDP] 抓包已启用：目标模式下 TCP / UDP 命中都会告警。\n");
    } else {
        printf("[UDP] 抓包未启用（需 root + libpcap）：目标模式仅能匹配 TCP 与已 connect 的 UDP。\n");
    }

    time_t last_resolve = time(NULL);

    while (running) {
        if (is_domain) {
            time_t now = time(NULL);
            if (now - last_resolve >= DNS_RESOLVE_INTERVAL) {
                char *new_ip_list[MAX_IPS] = {NULL};
                int new_ip_count = resolve_domain(target, new_ip_list, MAX_IPS);
                if (new_ip_count > 0) {
                    for (int i = 0; i < ip_count; i++) {
                        free(ip_list[i]);
                        ip_list[i] = NULL;
                    }
                    ip_count = new_ip_count;
                    for (int i = 0; i < ip_count; i++) {
                        ip_list[i] = new_ip_list[i];
                    }
                    printf("\n域名 %s 解析结果已刷新:\n", target);
                    for (int i = 0; i < ip_count; i++) {
                        printf("- %s\n", ip_list[i]);
                    }
                    printf("==========================================\n");
                } else {
                    for (int i = 0; i < MAX_IPS; i++) free(new_ip_list[i]);
                }
                last_resolve = now;
            }
        }

        /* /proc 只扫一遍：匹配目标由 match_target() 统一判断（支持多目标/通配符） */
        {
            DIR *proc_dir = opendir("/proc");
            if (!proc_dir) continue;

            struct dirent *entry;
            while ((entry = readdir(proc_dir)) != NULL) {
                if (!isdigit(entry->d_name[0])) continue;

                pid_t pid = atoi(entry->d_name);
                char path[MAX_PATH];
                snprintf(path, sizeof(path), "/proc/%d/fd", pid);
                DIR *fd_dir = opendir(path);
                if (!fd_dir) continue;

                struct dirent *fd_entry;
                while ((fd_entry = readdir(fd_dir)) != NULL) {
                    if (!isdigit(fd_entry->d_name[0])) continue;

                    char fd_path[MAX_FD_PATH];
                    char sock_path[MAX_PATH];
                    snprintf(fd_path, sizeof(fd_path), "%s/%s", path, fd_entry->d_name);
                    ssize_t len = readlink(fd_path, sock_path, sizeof(sock_path) - 1);
                    if (len < 0) continue;
                    sock_path[len] = '\0';

                    if (strncmp(sock_path, "socket:", 7) == 0) {
                        unsigned long inode = 0;
                        sscanf(sock_path, "socket:[%lu]", &inode);

                        char local_ip[INET_ADDRSTRLEN];
                        char remote_ip[INET_ADDRSTRLEN];
                        unsigned short local_port = 0, remote_port = 0;
                        int is_udp = 0;

                        if (get_ipv4_from_inode(inode, local_ip, &local_port,
                                                remote_ip, &remote_port, &is_udp)) {
                            const char *mt = match_target(remote_ip, (const char **)ip_list,
                                                          ip_count, is_wildcard, target);

                            if (mt) {
                                ProcessInfo info;
                                get_process_info(pid, &info);

                                time_t now = time(NULL);
                                char message[MAX_MESSAGE_SIZE];
                                snprintf(message, sizeof(message),
                                         "检测到与 %s 的连接\n协议: %s\n进程信息:\nPID: %d\n进程名称: %s\n可执行文件: %s\n用户: %s",
                                         mt, is_udp ? "UDP" : "TCP", info.pid, info.name, info.path, info.username);

                                int global_ok = (notify_interval <= 0) ||
                                                (now - last_notification >= notify_interval);
                                unsigned long wh = 0, stt = 0;
                                int should = 1;
                                if (webhook_url) {
                                    should = notify_gate(remote_ip, &wh, &stt, global_ok ? 0 : 1);
                                }

                                if (!silent_mode) {
                                    printf("\n%s\n", message);
                                    if (!should) {
                                        printf("（本次仅计数：%s，窗口累计 %lu 次）\n",
                                               global_ok ? "同一 IP 窗口内已推送过" : "全局节流期内", wh);
                                    }
                                    printf("------------------------------------------\n");
                                }

                                if (webhook_url && should) {
                                    char full[MAX_MESSAGE_SIZE];
                                    snprintf(full, sizeof(full),
                                             "%s\n本窗口累计命中: %lu 次（同一 IP 每 %d 秒最多推一次）\n该 IP 累计推送: %lu 次",
                                             message, wh, notify_window, stt);
                                    send_feishu_notification(full);
                                    last_notification = now;
                                }
                                if (info.cmdline) free(info.cmdline);
                            }
                        }
                    }
                }
                closedir(fd_dir);
            }
            closedir(proc_dir);
        }

        /* 抓包补充：未 connect 的 UDP（/proc 里对端是 0.0.0.0）也能按目标命中 */
        if (g_cap_enabled) {
            char *msgs[4] = {NULL};
            int shoulds[4] = {0};
            int np = 0;

            time_t nowc = time(NULL);
            int global_ok = (notify_interval <= 0) || (nowc - last_notification >= notify_interval);

            pthread_mutex_lock(&g_udp_mtx);
            for (int k = 0; k < MAX_UDP_PEERS; k++) {
                UdpCapPeer *e = &g_udp_peers[k];
                if (!e->used) continue;
                if (e->alerted >= e->count) continue;      /* 这批包已处理过 */
                const char *mt = match_target(e->remote_ip, (const char **)ip_list,
                                              ip_count, is_wildcard, target);
                if (!mt) continue;
                e->alerted = e->count;

                unsigned long wh = 0, stt = 0;
                int should = 1;
                if (webhook_url) {
                    should = notify_gate(e->remote_ip, &wh, &stt, global_ok ? 0 : 1);
                }

                unsigned short lp = e->local_port_cnt > 0 ? e->local_ports[0] : 0;
                char *m = (char *)malloc(MAX_MESSAGE_SIZE);
                if (!m) continue;
                snprintf(m, MAX_MESSAGE_SIZE,
                         "检测到与 %s 的连接\n协议: %s\n进程信息:\nPID: %d\n进程名称: %s\n可执行文件: %s\n本地地址: %s:%u\n远程地址: %s:%u\n本窗口累计命中: %lu 次（同一 IP 每 %d 秒最多推一次）",
                         mt, (e->proto == 1 ? "ICMP" : "UDP"),
                         (int)e->pid, e->name, e->path,
                         e->local_ip[0] ? e->local_ip : "0.0.0.0", (unsigned)lp,
                         e->remote_ip, (unsigned)e->remote_port,
                         wh, notify_window);
                if (np < 4) { msgs[np] = m; shoulds[np] = should; np++; } else free(m);
            }
            pthread_mutex_unlock(&g_udp_mtx);

            /* 锁外输出/推送：飞书是同步 HTTP，不能持锁 */
            for (int q = 0; q < np; q++) {
                if (!silent_mode) {
                    printf("\n%s\n", msgs[q]);
                    if (!shoulds[q]) {
                        printf("（同一 IP 在 %d 秒窗口内已推送过，本次仅计数，不重复推送）\n", notify_window);
                    }
                    printf("------------------------------------------\n");
                }
                if (webhook_url && shoulds[q]) {
                    send_feishu_notification(msgs[q]);
                    last_notification = time(NULL);
                }
                free(msgs[q]);
            }
        }

        usleep(100000);
    }

    for (int i = 0; i < ip_count; i++) {
        free(ip_list[i]);
    }

    printf("\n停止监控\n");
    return 0;
}