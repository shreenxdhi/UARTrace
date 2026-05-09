/*
 * uartrace.c - UARTrace packet capture tool for monitoring FPGA<->host traffic
 *
 * Opens a raw socket and captures IPv4 TCP/UDP packets. Written to
 * debug UART communication from a Spartan 3 FPGA bridged to TCP via socat.
 *
 * Usage: sudo ./uartrace [target_ip] [logfile]
 *        sudo ./uartrace 192.168.1.10 session.log
 *
 * Needs root (or CAP_NET_RAW on Linux). Primary target is Linux;
 * macOS is supported in fallback mode (TCP only, IP-level).
 *
 * Author: Shreenidhi Vasishta
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <stdint.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>

#define SNAP_LEN        65536
#define MAX_CONNS       4096
#define LOG_FLUSH_EVERY 10

#define TOOL_NAME       "uartrace"

#define COL_RESET  "\033[0m"
#define COL_RED    "\033[1;31m"
#define COL_YELLOW "\033[1;33m"
#define COL_CYAN   "\033[1;36m"
#define COL_GREEN  "\033[1;32m"

/*
 * We define our own header structs so the code doesn't depend on
 * platform-specific kernel headers. All fields are in network byte order
 * as they appear on the wire; use ntohs/ntohl before using them.
 */

typedef struct {
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t eth_type;
} __attribute__((packed)) eth_hdr_t;

#define ETHTYPE_IPV4  0x0800
#define ETH_HDR_LEN   14

typedef struct {
    uint8_t  ver_ihl;
    uint8_t  dscp_ecn;
    uint16_t tot_len;
    uint16_t id;
    uint16_t flags_frag;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;
} __attribute__((packed)) ip_hdr_t;

/* IHL field is the low nibble of ver_ihl, in 32-bit word units */
#define IP_HDR_LEN(ip)  (((ip)->ver_ihl & 0x0F) * 4)

#define PROTO_TCP  6
#define PROTO_UDP  17

typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack_seq;
    uint8_t  data_off;
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urg_ptr;
} __attribute__((packed)) tcp_hdr_t;

#define TF_FIN  0x01
#define TF_SYN  0x02
#define TF_RST  0x04
#define TF_PSH  0x08
#define TF_ACK  0x10
#define TF_URG  0x20

typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} __attribute__((packed)) udp_hdr_t;

/* --- retransmission tracking ------------------------------------------ */

/*
 * Track the last-seen sequence number per TCP 4-tuple.
 * Fixed-size open-addressed hash table with linear probing.
 * No heap allocation - keeps it simple for long-running sessions.
 */
typedef struct {
    uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port;
    uint32_t last_seq;
    int      used;
} conn_t;

static conn_t conn_table[MAX_CONNS];

static int hash4(uint32_t sip, uint32_t dip, uint16_t sp, uint16_t dp)
{
    uint64_t k = ((uint64_t)sip << 32) ^ (uint64_t)dip
                 ^ ((uint32_t)sp << 16) ^ dp;
    k *= 2654435761ULL;
    return (int)(k % MAX_CONNS);
}

/* Returns 1 if seq was already seen on this connection, 0 otherwise */
static int is_retransmission(uint32_t sip, uint32_t dip,
                              uint16_t sp, uint16_t dp, uint32_t seq)
{
    int idx = hash4(sip, dip, sp, dp);
    int start = idx;

    do {
        conn_t *e = &conn_table[idx];

        if (!e->used) {
            e->src_ip = sip; e->dst_ip = dip;
            e->src_port = sp; e->dst_port = dp;
            e->last_seq = seq;
            e->used = 1;
            return 0;
        }

        if (e->src_ip == sip && e->dst_ip == dip &&
            e->src_port == sp && e->dst_port == dp)
        {
            if (e->last_seq == seq)
                return 1;
            e->last_seq = seq;
            return 0;
        }

        idx = (idx + 1) % MAX_CONNS;
    } while (idx != start);

    return 0; /* table full */
}

/* --- logging ---------------------------------------------------------- */

static FILE *log_fp       = NULL;
static char  log_path[256] = "uartrace.log";
static long  pkt_count    = 0;

static void timestamp(char *buf, size_t len)
{
    struct timespec ts;
    struct tm t;
    clock_gettime(CLOCK_REALTIME, &ts);
    localtime_r(&ts.tv_sec, &t);
    strftime(buf, len - 5, "%Y-%m-%d %H:%M:%S", &t);
    char ms[6];
    snprintf(ms, sizeof(ms), ".%03ld", ts.tv_nsec / 1000000L);
    strncat(buf, ms, len - strlen(buf) - 1);
}


static void log_write(const char *line)
{
    if (!log_fp) return;
    fprintf(log_fp, "%s\n", line);
    if (++pkt_count % LOG_FLUSH_EVERY == 0)
        fflush(log_fp);
}

/* --- IP filter -------------------------------------------------------- */

static int      filter_on = 0;
static uint32_t filter_ip = 0; /* network byte order */

static int passes_filter(uint32_t src, uint32_t dst)
{
    if (!filter_on) return 1;
    return (src == filter_ip || dst == filter_ip);
}

/* --- packet parsing --------------------------------------------------- */

static void flags_to_str(uint8_t flags, char *out, size_t olen)
{
    out[0] = '\0';
    if (flags & TF_SYN) strncat(out, "SYN ", olen - strlen(out) - 1);
    if (flags & TF_ACK) strncat(out, "ACK ", olen - strlen(out) - 1);
    if (flags & TF_FIN) strncat(out, "FIN ", olen - strlen(out) - 1);
    if (flags & TF_RST) strncat(out, "RST ", olen - strlen(out) - 1);
    if (flags & TF_PSH) strncat(out, "PSH ", olen - strlen(out) - 1);
    if (flags & TF_URG) strncat(out, "URG ", olen - strlen(out) - 1);
    size_t n = strlen(out);
    if (n > 0 && out[n-1] == ' ') out[n-1] = '\0';
}

static void process_packet(const unsigned char *buf, int len)
{
    if (len < ETH_HDR_LEN) return;

    const eth_hdr_t *eth = (const eth_hdr_t *)buf;
    if (ntohs(eth->eth_type) != ETHTYPE_IPV4) return;

    int ip_off = ETH_HDR_LEN;
    if (len < ip_off + (int)sizeof(ip_hdr_t)) return;

    const ip_hdr_t *ip = (const ip_hdr_t *)(buf + ip_off);
    int ihl = IP_HDR_LEN(ip);
    if (ihl < 20) return;

    if (!passes_filter(ip->src_ip, ip->dst_ip)) return;

    char sip[INET_ADDRSTRLEN], dip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->src_ip, sip, sizeof(sip));
    inet_ntop(AF_INET, &ip->dst_ip, dip, sizeof(dip));

    char ts[40];
    timestamp(ts, sizeof(ts));

    char logbuf[512];
    int  l4 = ip_off + ihl;

    if (ip->protocol == PROTO_TCP) {
        if (len < l4 + (int)sizeof(tcp_hdr_t)) return;

        const tcp_hdr_t *tcp = (const tcp_hdr_t *)(buf + l4);
        uint16_t sp  = ntohs(tcp->src_port);
        uint16_t dp  = ntohs(tcp->dst_port);
        uint32_t seq = ntohl(tcp->seq);
        uint32_t ack = ntohl(tcp->ack_seq);

        char fstr[48];
        flags_to_str(tcp->flags, fstr, sizeof(fstr));

        int retx = is_retransmission(ip->src_ip, ip->dst_ip,
                                     tcp->src_port, tcp->dst_port, seq);

        if (retx) {
            printf(COL_RED "[%s] RETX TCP %s:%u -> %s:%u  seq=%u ack=%u [%s] ttl=%d len=%d\n" COL_RESET,
                   ts, sip, sp, dip, dp, seq, ack, fstr, ip->ttl, ntohs(ip->tot_len));
        } else {
            printf(COL_CYAN "[%s] TCP  %s:%u -> %s:%u  seq=%u ack=%u [%s] ttl=%d len=%d\n" COL_RESET,
                   ts, sip, sp, dip, dp, seq, ack, fstr, ip->ttl, ntohs(ip->tot_len));
        }

        snprintf(logbuf, sizeof(logbuf),
                 "[%s] %sTCP %s:%u -> %s:%u seq=%u ack=%u [%s] ttl=%d len=%d",
                 ts, retx ? "RETX " : "",
                 sip, sp, dip, dp, seq, ack, fstr, ip->ttl, ntohs(ip->tot_len));
        log_write(logbuf);

    } else if (ip->protocol == PROTO_UDP) {
        if (len < l4 + (int)sizeof(udp_hdr_t)) return;

        const udp_hdr_t *udp = (const udp_hdr_t *)(buf + l4);
        uint16_t sp = ntohs(udp->src_port);
        uint16_t dp = ntohs(udp->dst_port);

        printf(COL_GREEN "[%s] UDP  %s:%u -> %s:%u  ttl=%d len=%d\n" COL_RESET,
               ts, sip, sp, dip, dp, ip->ttl, ntohs(ip->tot_len));

        snprintf(logbuf, sizeof(logbuf),
                 "[%s] UDP %s:%u -> %s:%u ttl=%d len=%d",
                 ts, sip, sp, dip, dp, ip->ttl, ntohs(ip->tot_len));
        log_write(logbuf);

    } else {
        printf(COL_YELLOW "[%s] proto=%d %s -> %s ttl=%d len=%d\n" COL_RESET,
               ts, ip->protocol, sip, dip, ip->ttl, ntohs(ip->tot_len));
    }
}

/* --- signal handling -------------------------------------------------- */

static volatile int running = 1;

static void on_signal(int sig)
{
    (void)sig;
    running = 0;
}

/* --- main ------------------------------------------------------------- */

int main(int argc, char *argv[])
{
    if (argc >= 2) {
        struct in_addr addr;
        if (inet_pton(AF_INET, argv[1], &addr) == 1) {
            filter_on = 1;
            filter_ip = addr.s_addr;
            printf(TOOL_NAME ": filter set to %s\n", argv[1]);
        } else {
            fprintf(stderr, TOOL_NAME ": bad IP '%s', ignoring\n", argv[1]);
        }
    }

    if (argc >= 3) {
        strncpy(log_path, argv[2], sizeof(log_path) - 1);
        log_path[sizeof(log_path) - 1] = '\0'; /* strncpy doesn't guarantee termination */
    }

    {
        FILE *f = fopen(log_path, "a");
        if (f != NULL) {
            char ts[40];
            timestamp(ts, sizeof(ts));
            fprintf(f, "--- session start %s ---\n", ts);
            fflush(f);
            log_fp = f;
            printf("logging to %s\n", log_path);
        } else {
            fprintf(stderr, "warning: can't open %s: %s\n",
                    log_path, strerror(errno));
        }
    }

    int sock;

#ifdef __linux__
    /* ETH_P_ALL = 0x0003, capture every Ethernet frame */
    sock = socket(AF_PACKET, SOCK_RAW, htons(0x0003));
    if (sock < 0) {
        perror(TOOL_NAME ": socket");
        fprintf(stderr, TOOL_NAME ": need root or CAP_NET_RAW\n");
        return 1;
    }
#else
    /* macOS: no AF_PACKET, fall back to IP-level. TCP only. */
    sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (sock < 0) {
        perror(TOOL_NAME ": socket");
        return 1;
    }
    int one = 1;
    setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));
    fprintf(stderr, TOOL_NAME ": macOS mode, TCP only (no Ethernet header)\n");
#endif

    signal(SIGINT,  on_signal);
    signal(SIGTERM, on_signal);

    printf(TOOL_NAME ": listening (Ctrl-C to stop)\n\n");

    unsigned char buf[SNAP_LEN];
    long total = 0;

    while (running) {
        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0, NULL, NULL);
        if (n < 0) {
            if (errno == EINTR) break;
            perror("recvfrom");
            break;
        }

#ifdef __linux__
        process_packet(buf, (int)n);
#else
        /* macOS gives us the packet starting from the IP header.
         * Prepend a dummy Ethernet header so process_packet() works. */
        if ((size_t)n + ETH_HDR_LEN > sizeof(buf)) continue;
        unsigned char frame[SNAP_LEN];
        memset(frame, 0, ETH_HDR_LEN);
        frame[12] = 0x08; frame[13] = 0x00; /* EtherType: IPv4 */
        memcpy(frame + ETH_HDR_LEN, buf, (size_t)n);
        process_packet(frame, (int)(n + ETH_HDR_LEN));
#endif
        total++;
    }

    close(sock);

    {
        FILE *f = log_fp;
        if (f != NULL) {
            char ts[40];
            timestamp(ts, sizeof(ts));
            fprintf(f, "--- session end %s | %ld packets ---\n\n", ts, total);
            fclose(f);
            log_fp = NULL;
        }
    }

    printf("\n" TOOL_NAME ": captured %ld packets, log: %s\n", total, log_path);
    return 0;
}
