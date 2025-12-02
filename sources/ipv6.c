#include "ipv6.h"

#include <stdio.h>
#include <arpa/inet.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/icmp6.h>

typedef void (*ipv6_proto_handler_t)(const char *src6, const char *dst6,
                                     const u_char *l4, int l4_len, int pkt_len);

static void handle_ipv6_tcp(const char *src6, const char *dst6,
                            const u_char *l4, int l4_len, int pkt_len)
{
    if (l4_len >= (int)sizeof(struct tcphdr))
    {
        const struct tcphdr *th = (const struct tcphdr *)l4;
        printf(" | IPv6 %s:%u -> %s:%u TCP flags=0x%02x len=%d\n",
               src6, ntohs(th->th_sport), dst6, ntohs(th->th_dport),
               (unsigned)((th->th_flags) & 0xFF), pkt_len);
    }
    else
    {
        printf(" | IPv6 %s -> %s TCP (trunc) len=%d\n", src6, dst6, pkt_len);
    }
}

static void handle_ipv6_udp(const char *src6, const char *dst6,
                            const u_char *l4, int l4_len, int pkt_len)
{
    if (l4_len >= (int)sizeof(struct udphdr))
    {
        const struct udphdr *uh = (const struct udphdr *)l4;
        printf(" | IPv6 %s:%u -> %s:%u UDP len=%u\n",
               src6, ntohs(uh->uh_sport), dst6, ntohs(uh->uh_dport),
               ntohs(uh->uh_ulen));
    }
    else
    {
        printf(" | IPv6 %s -> %s UDP (trunc) len=%d\n", src6, dst6, pkt_len);
    }
}

static void handle_ipv6_icmpv6(const char *src6, const char *dst6,
                               const u_char *l4, int l4_len, int pkt_len)
{
    if (l4_len >= (int)sizeof(struct icmp6_hdr))
    {
        const struct icmp6_hdr *ic6 = (const struct icmp6_hdr *)l4;
        printf(" | IPv6 %s -> %s ICMPv6 type=%u code=%u\n",
               src6, dst6, (unsigned)ic6->icmp6_type, (unsigned)ic6->icmp6_code);
    }
    else
    {
        printf(" | IPv6 %s -> %s ICMPv6 (trunc) len=%d\n", src6, dst6, pkt_len);
    }
}

static void handle_ipv6_other(const char *src6, const char *dst6,
                              const u_char *l4, int l4_len, int pkt_len)
{
    (void)l4;
    (void)l4_len;
    printf(" | IPv6 %s -> %s nh=? len=%d\n", src6, dst6, pkt_len);
}

typedef struct
{
    uint8_t nh;
    ipv6_proto_handler_t handler;
} ipv6_proto_entry_t;

static const ipv6_proto_entry_t ipv6_proto_handlers[] = {
    {IPPROTO_TCP, handle_ipv6_tcp},
    {IPPROTO_UDP, handle_ipv6_udp},
    {IPPROTO_ICMPV6, handle_ipv6_icmpv6},
};

void handle_ipv6_packet(const u_char *payload, int pay_len, int pkt_len)
{
    if (pay_len < (int)sizeof(struct ip6_hdr))
    {
        printf(" | IPv6 (truncated) len=%d\n", pay_len);
        return;
    }
    const struct ip6_hdr *ip6 = (const struct ip6_hdr *)payload;
    char src6[INET6_ADDRSTRLEN];
    char dst6[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &ip6->ip6_src, src6, sizeof(src6));
    inet_ntop(AF_INET6, &ip6->ip6_dst, dst6, sizeof(dst6));
    uint8_t nh = ip6->ip6_nxt;
    const u_char *l4 = payload + sizeof(struct ip6_hdr);
    int l4_len = pay_len - (int)sizeof(struct ip6_hdr);

    ipv6_proto_handler_t handler = handle_ipv6_other;
    for (size_t i = 0; i < sizeof(ipv6_proto_handlers) / sizeof(ipv6_proto_handlers[0]); i++)
    {
        if (ipv6_proto_handlers[i].nh == nh)
        {
            handler = ipv6_proto_handlers[i].handler;
            break;
        }
    }
    handler(src6, dst6, l4, l4_len, pkt_len);
}
