#include "ipv4.h"

#include <stdio.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>

typedef void (*ipv4_proto_handler_t)(const char *src, const char *dst, const u_char *l4, int l4_len, int pkt_len);

static void handle_ipv4_tcp(const char *src, const char *dst, const u_char *l4, int l4_len, int pkt_len)
{
    if (l4_len >= (int)sizeof(struct tcphdr))
    {
        const struct tcphdr *th = (const struct tcphdr *)l4;
        printf(" | IPv4 %s:%u -> %s:%u TCP flags=0x%02x len=%d\n",
               src, ntohs(th->th_sport), dst, ntohs(th->th_dport),
               (unsigned)((th->th_flags) & 0xFF), pkt_len);
    }
    else
    {
        printf(" | IPv4 %s -> %s TCP (trunc) len=%d\n", src, dst, pkt_len);
    }
}

static void handle_ipv4_udp(const char *src, const char *dst, const u_char *l4, int l4_len, int pkt_len)
{
    if (l4_len >= (int)sizeof(struct udphdr))
    {
        const struct udphdr *uh = (const struct udphdr *)l4;
        printf(" | IPv4 %s:%u -> %s:%u UDP len=%u\n",
               src, ntohs(uh->uh_sport), dst, ntohs(uh->uh_dport),
               ntohs(uh->uh_ulen));
    }
    else
    {
        printf(" | IPv4 %s -> %s UDP (trunc) len=%d\n", src, dst, pkt_len);
    }
}

static void handle_ipv4_icmp(const char *src, const char *dst, const u_char *l4, int l4_len, int pkt_len)
{
    if (l4_len >= (int)sizeof(struct icmp))
    {
        const struct icmp *ic = (const struct icmp *)l4;
        printf(" | IPv4 %s -> %s ICMP type=%u code=%u\n", src, dst, (unsigned)ic->icmp_type, (unsigned)ic->icmp_code);
    }
    else
    {
        printf(" | IPv4 %s -> %s ICMP (trunc) len=%d\n", src, dst, pkt_len);
    }
}

static void handle_ipv4_other(const char *src, const char *dst, const u_char *l4, int l4_len, int pkt_len)
{
    (void)l4;
    (void)l4_len;
    printf(" | IPv4 %s -> %s proto=? len=%d\n", src, dst, pkt_len);
}

typedef struct
{
    uint8_t proto;
    ipv4_proto_handler_t handler;
} ipv4_proto_entry_t;

static const ipv4_proto_entry_t ipv4_proto_handlers[] = {
    {IPPROTO_TCP, handle_ipv4_tcp},
    {IPPROTO_UDP, handle_ipv4_udp},
    {IPPROTO_ICMP, handle_ipv4_icmp},
};

void handle_ipv4_packet(const u_char *payload, int pay_len, int pkt_len)
{
    if (pay_len < (int)sizeof(struct ip))
    {
        printf(" | IPv4 (truncated) len=%d\n", pay_len);
        return;
    }
    const struct ip *ip = (const struct ip *)payload;
    int ihl = ip->ip_hl * 4;
    if (pay_len < ihl)
    {
        printf(" | IPv4 (bad ihl) len=%d\n", pay_len);
        return;
    }
    char src[INET_ADDRSTRLEN];
    char dst[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->ip_src, src, sizeof(src));
    inet_ntop(AF_INET, &ip->ip_dst, dst, sizeof(dst));
    const u_char *l4 = payload + ihl;
    int l4_len = pay_len - ihl;

    ipv4_proto_handler_t handler = handle_ipv4_other;
    for (size_t i = 0; i < sizeof(ipv4_proto_handlers) / sizeof(ipv4_proto_handlers[0]); i++)
    {
        if (ipv4_proto_handlers[i].proto == ip->ip_p)
        {
            handler = ipv4_proto_handlers[i].handler;
            break;
        }
    }
    handler(src, dst, l4, l4_len, pkt_len);
}
