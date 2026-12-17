/*
 * Minimal example of embedding the NeuVector DPI engine (dp/dpi) in a
 * stand-alone program and feeding it Ethernet frames from a pcap file.
 *
 * Build (Linux):
 *     make -C dp/embed
 *
 * Run:
 *     dp/embed/embed_dpi -p <capture.pcap> [-m <ep-mac>] [-d <debug-level>]...
 *
 * Without -m the engine runs in promiscuous mode with the dummy endpoint
 * (same as `dp -p`): every packet is inspected and identified applications
 * are collected in the dummy endpoint's app_map and printed at the end.
 *
 * With -m the frames are attributed to a real endpoint whose MAC is
 * <ep-mac>: frames with dst = <ep-mac> are ingress, frames with
 * src = <ep-mac> are egress. Session start/end reports (connect_report)
 * then carry the identified application, protocol and policy action.
 *
 * The engine is single-threaded here: one thread owns THREAD_ID 0 and
 * all per-thread DPI state (g_dpi_thread_data[0]).
 */

#define _GNU_SOURCE

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/ether.h>
#include <netinet/in.h>
#include <linux/if_ether.h>
#include <pthread.h>
#include <sys/time.h>

#include <pcap/pcap.h>

#include "urcu.h"
#include "apis.h"
#include "debug.h"
#include "utils/helper.h"
#include "utils/rcu_map.h"
#include "dpi/dpi_module.h"

/* Globals normally defined by dp/main.c (main.o is not linked here). */
__thread int THREAD_ID;
__thread char THREAD_NAME[MAX_THREAD_NAME_LEN];

int g_running;
dp_mnt_shm_t *g_shm;
rcu_map_t g_ep_map;
struct cds_list_head g_subnet4_list;
struct cds_list_head g_subnet6_list;
struct timeval g_now;
int g_dp_threads = 0;
int g_stats_slot = 0;
char *g_in_iface;
pthread_mutex_t g_debug_lock = PTHREAD_MUTEX_INITIALIZER;
io_callback_t g_callback;
io_config_t g_config;

/* Defined in dp/ctrl.c */
extern void init_dummy_ep(io_ep_t *ep);

static io_ep_t *g_real_ep;
static struct ether_addr g_real_ep_mac;
static struct timeval g_last_ts;

/* ------------------------------------------------------------------ */
/* RCU map match/hash callbacks (same as dp/main.c and dp/ctrl.c)      */
/* ------------------------------------------------------------------ */

static int dp_ep_match(struct cds_lfht_node *ht_node, const void *key)
{
    io_mac_t *ht_mac = STRUCT_OF(ht_node, io_mac_t, node);
    const uint8_t *mac = key;

    return memcmp(mac, &ht_mac->mac, sizeof(ht_mac->mac)) == 0 ? 1 : 0;
}

static uint32_t dp_ep_hash(const void *key)
{
    return sdbm_hash(key, ETH_ALEN);
}

static uint32_t ep_app_hash(const void *key)
{
    const io_app_t *app = key;
    return app->port ^ app->ip_proto;
}

static int ep_app_match(struct cds_lfht_node *ht_node, const void *key)
{
    io_app_t *app = STRUCT_OF(ht_node, io_app_t, node);
    const io_app_t *k = key;
    return app->port == k->port && app->ip_proto == k->ip_proto;
}

static const char *app_name(uint32_t app)
{
    switch (app) {
    case DPI_APP_HTTP:       return "HTTP";
    case DPI_APP_SSL:        return "SSL";
    case DPI_APP_SSH:        return "SSH";
    case DPI_APP_DNS:        return "DNS";
    case DPI_APP_DHCP:       return "DHCP";
    case DPI_APP_NTP:        return "NTP";
    case DPI_APP_TFTP:       return "TFTP";
    case DPI_APP_ECHO:       return "ECHO";
    case DPI_APP_RTSP:       return "RTSP";
    case DPI_APP_SIP:        return "SIP";
    case DPI_APP_MYSQL:      return "MYSQL";
    case DPI_APP_REDIS:      return "REDIS";
    case DPI_APP_ZOOKEEPER:  return "ZOOKEEPER";
    case DPI_APP_CASSANDRA:  return "CASSANDRA";
    case DPI_APP_MONGODB:    return "MONGODB";
    case DPI_APP_POSTGRESQL: return "POSTGRESQL";
    case DPI_APP_KAFKA:      return "KAFKA";
    case DPI_APP_COUCHBASE:  return "COUCHBASE";
    case DPI_APP_SPARK:      return "SPARK";
    case DPI_APP_TNS:        return "TNS";
    case DPI_APP_TDS:        return "TDS";
    case DPI_APP_GRPC:       return "GRPC";
    default:                 return "UNKNOWN";
    }
}

/* ------------------------------------------------------------------ */
/* io_callback_t implementation                                        */
/* ------------------------------------------------------------------ */

static int cb_debug(bool print_ts, const char *fmt, va_list args)
{
    return vfprintf(stderr, fmt, args);
}

static int cb_send_packet(io_ctx_t *ctx, uint8_t *pkt, int len)
{
    return len;
}

static int cb_send_ctrl_json(json_t *root)
{
    return 0;
}

static int cb_send_ctrl_binary(void *buf, int len)
{
    return len;
}

static int cb_threat_log(DPMsgThreatLog *log)
{
    char sip[INET6_ADDRSTRLEN] = "", dip[INET6_ADDRSTRLEN] = "";
    uint16_t eth_type = ntohs(log->EtherType);

    if (eth_type == ETH_P_IP) {
        inet_ntop(AF_INET, log->SrcIP, sip, sizeof(sip));
        inet_ntop(AF_INET, log->DstIP, dip, sizeof(dip));
    } else if (eth_type == ETH_P_IPV6) {
        inet_ntop(AF_INET6, log->SrcIP, sip, sizeof(sip));
        inet_ntop(AF_INET6, log->DstIP, dip, sizeof(dip));
    }

    printf("[threat] id=%u action=%s severity=%u %s:%u -> %s:%u proto=%u app=%u(%s) msg=%s\n",
           ntohl(log->ThreatID), debug_action_name(log->Action), log->Severity,
           sip, ntohs(log->SrcPort), dip, ntohs(log->DstPort), log->IPProto,
           ntohs(log->Application), app_name(ntohs(log->Application)), log->Msg);
    return 0;
}

static int cb_traffic_log(DPMsgSession *log)
{
    return sizeof(*log);
}

static int cb_connect_report(DPMsgSession *log, DPMonitorMetric *metric,
                             int count_session, int count_violate)
{
    char cip[INET6_ADDRSTRLEN] = "", sip[INET6_ADDRSTRLEN] = "";

    if (log->EtherType == ETH_P_IP) {
        inet_ntop(AF_INET, log->ClientIP, cip, sizeof(cip));
        inet_ntop(AF_INET, log->ServerIP, sip, sizeof(sip));
    } else {
        inet_ntop(AF_INET6, log->ClientIP, cip, sizeof(cip));
        inet_ntop(AF_INET6, log->ServerIP, sip, sizeof(sip));
    }

    printf("[%s] %s:%u -> %s:%u proto=%u app=%u(%s) pkts=%u/%u bytes=%u/%u "
           "policy=%u id=%u violate=%d\n",
           count_session ? "session-start" : "session-end",
           cip, log->ClientPort, sip, log->ServerPort, log->IPProto,
           log->Application, app_name(log->Application),
           log->ClientPkts, log->ServerPkts,
           log->ClientBytes, log->ServerBytes,
           log->PolicyAction, log->PolicyId, count_violate);
    return sizeof(*log);
}

/* ------------------------------------------------------------------ */
/* Endpoint registration                                               */
/* ------------------------------------------------------------------ */

static io_ep_t *add_endpoint(const char *mac_str)
{
    struct ether_addr mac_addr;

    if (ether_aton_r(mac_str, &mac_addr) == NULL) {
        return NULL;
    }

    /* Same layout as dp_ctrl_add_mac(): 3 io_mac_t followed by io_ep_t. */
    void *buf = calloc(1, sizeof(io_mac_t) * 3 + sizeof(io_ep_t));
    if (buf == NULL) {
        return NULL;
    }

    io_mac_t *mac = (io_mac_t *)buf;
    io_mac_t *ucmac = (io_mac_t *)((uint8_t *)buf + sizeof(io_mac_t));
    io_mac_t *bcmac = (io_mac_t *)((uint8_t *)buf + sizeof(io_mac_t) * 2);
    io_ep_t *ep = (io_ep_t *)((uint8_t *)buf + sizeof(io_mac_t) * 3);

    ep->mac = mac;
    ep->ucmac = ucmac;
    ep->bcmac = bcmac;
    mac->mac = mac_addr;
    mac->ep = ep;
    ep->tap = false;

    rcu_map_init(&ep->app_map, 8, offsetof(io_app_t, node),
                 ep_app_match, ep_app_hash);

    rcu_read_lock();
    rcu_map_add(&g_ep_map, mac, &mac->mac);
    rcu_read_unlock();

    return ep;
}

/* ------------------------------------------------------------------ */
/* Packet feed                                                         */
/* ------------------------------------------------------------------ */

static void on_packet(u_char *user, const struct pcap_pkthdr *hdr,
                      const u_char *pkt)
{
    io_ctx_t ctx;

    memset(&ctx, 0, sizeof(ctx));
    ctx.tick = (uint32_t)hdr->ts.tv_sec;
    ctx.stats_slot = g_stats_slot;

    if (g_real_ep != NULL) {
        /* Real endpoint: match dst/src MAC against the endpoint MAC. */
        ctx.ep_mac = g_real_ep_mac;
        ctx.tc = true;
        ctx.tap = false;
    } else {
        /* Promiscuous mode: dummy endpoint, like `dp -p`. */
        ctx.tap = true;
    }

    g_now = hdr->ts;
    dpi_recv_packet(&ctx, (uint8_t *)pkt, hdr->caplen);

    if (hdr->ts.tv_sec > g_last_ts.tv_sec) {
        dpi_timeout((uint32_t)hdr->ts.tv_sec);
        g_last_ts = hdr->ts;
    }
}

static bool dump_app(struct cds_lfht_node *ht_node, void *args)
{
    io_app_t *app = STRUCT_OF(ht_node, io_app_t, node);

    printf("  port=%-5u ip_proto=%u app=%u(%s) proto=%u server=%u version=%s\n",
           app->port, app->ip_proto, app->application,
           app_name(app->application), app->proto, app->server, app->version);
    return false;
}

static void dump_endpoint_apps(const char *label, io_ep_t *ep)
{
    printf("Identified applications for %s:\n", label);
    rcu_read_lock();
    rcu_map_for_each(&ep->app_map, dump_app, NULL);
    rcu_read_unlock();
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s -p <pcap file> [-m <endpoint mac>] [-d <debug level>]\n"
            "  -p  pcap file to replay\n"
            "  -m  endpoint MAC (e.g. 00:11:22:33:44:55); omit for promiscuous mode\n"
            "  -d  debug level: all, init, error, packet, session, timer, tcp,\n"
            "      parser, log, policy, dlp, ctrl\n",
            prog);
}

int main(int argc, char *argv[])
{
    const char *pcap_file = NULL;
    const char *ep_mac_str = NULL;
    const char *label;
    pcap_t *pcap;
    char errbuf[PCAP_ERRBUF_SIZE];
    int c;

    while ((c = getopt(argc, argv, "p:m:d:h")) != -1) {
        switch (c) {
        case 'p':
            pcap_file = optarg;
            break;
        case 'm':
            ep_mac_str = optarg;
            break;
        case 'd':
            if (optarg[0] == '-') {
                g_debug_levels &= ~debug_name2level(optarg + 1);
            } else {
                g_debug_levels |= debug_name2level(optarg);
            }
            break;
        case 'h':
        default:
            usage(argv[0]);
            return 1;
        }
    }

    if (pcap_file == NULL) {
        usage(argv[0]);
        return 1;
    }

    THREAD_ID = 0;
    strlcpy(THREAD_NAME, "embed", sizeof(THREAD_NAME));
    g_running = 1;

    rcu_register_thread();

    memset(&g_config, 0, sizeof(g_config));
    rcu_map_init(&g_ep_map, 16, offsetof(io_mac_t, node),
                 dp_ep_match, dp_ep_hash);
    CDS_INIT_LIST_HEAD(&g_subnet4_list);
    CDS_INIT_LIST_HEAD(&g_subnet6_list);

    init_dummy_ep(&g_config.dummy_ep);
    g_config.dummy_mac.ep = &g_config.dummy_ep;

    if (ep_mac_str != NULL) {
        g_real_ep = add_endpoint(ep_mac_str);
        if (g_real_ep == NULL) {
            fprintf(stderr, "Invalid endpoint MAC: %s\n", ep_mac_str);
            return 1;
        }
        ether_aton_r(ep_mac_str, &g_real_ep_mac);
        label = ep_mac_str;
    } else {
        g_config.promisc = true;
        label = "dummy endpoint (promiscuous)";
    }

    g_callback.debug = cb_debug;
    g_callback.send_packet = cb_send_packet;
    g_callback.send_ctrl_json = cb_send_ctrl_json;
    g_callback.send_ctrl_binary = cb_send_ctrl_binary;
    g_callback.threat_log = cb_threat_log;
    g_callback.traffic_log = cb_traffic_log;
    g_callback.connect_report = cb_connect_report;

    dpi_setup(&g_callback, &g_config);
    dpi_init(DPI_INIT);

    pcap = pcap_open_offline(pcap_file, errbuf);
    if (pcap == NULL) {
        fprintf(stderr, "Cannot open pcap file %s: %s\n", pcap_file, errbuf);
        return 1;
    }

    pcap_loop(pcap, -1, on_packet, NULL);
    pcap_close(pcap);

    /* Flush pending session timers so end-of-session reports are emitted. */
    dpi_timeout((uint32_t)g_last_ts.tv_sec + 3600);

    dump_endpoint_apps(label, g_real_ep ? g_real_ep : &g_config.dummy_ep);

    rcu_unregister_thread();
    return 0;
}
