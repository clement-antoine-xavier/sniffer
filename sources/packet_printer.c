#include "packet_printer.h"

#include <stdio.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>

static void print_mac(const u_char *m)
{
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           m[0], m[1], m[2], m[3], m[4], m[5]);
}

void print_packet_hex(const u_char *packet, int length)
{
    printf("Packet len %d\n", length);
    for (int i = 0; i < length; i++)
    {
        printf("%02x ", packet[i]);
        if ((i + 1) % 16 == 0)
            printf("\n");
    }
    printf("\n");
}

void print_packet_summary(const u_char *packet, int length)
{
    if (!packet || length < (int)sizeof(struct ether_header))
    {
        printf("Packet len %d (too short)\n", length);
        return;
    }

    const struct ether_header *eth = (const struct ether_header *)packet;
    uint16_t eth_type = ntohs(eth->ether_type);

    printf("ETH ");
    print_mac(eth->ether_shost);
    printf(" -> ");
    print_mac(eth->ether_dhost);
    printf(" type 0x%04x", eth_type);

    const u_char *payload = packet + sizeof(struct ether_header);
    int pay_len = length - (int)sizeof(struct ether_header);

    if (eth_type == ETHERTYPE_IP)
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

        switch (ip->ip_p)
        {
        case IPPROTO_TCP:
            if (l4_len >= (int)sizeof(struct tcphdr))
            {
                const struct tcphdr *th = (const struct tcphdr *)l4;
                printf(" | IPv4 %s:%u -> %s:%u TCP flags=0x%02x len=%d\n",
                       src, ntohs(th->th_sport), dst, ntohs(th->th_dport),
                       (unsigned)((th->th_flags) & 0xFF), length);
            }
            else
            {
                printf(" | IPv4 %s -> %s TCP (trunc) len=%d\n", src, dst, length);
            }
            break;
        case IPPROTO_UDP:
            if (l4_len >= (int)sizeof(struct udphdr))
            {
                const struct udphdr *uh = (const struct udphdr *)l4;
                printf(" | IPv4 %s:%u -> %s:%u UDP len=%u\n",
                       src, ntohs(uh->uh_sport), dst, ntohs(uh->uh_dport),
                       ntohs(uh->uh_ulen));
            }
            else
            {
                printf(" | IPv4 %s -> %s UDP (trunc) len=%d\n", src, dst, length);
            }
            break;
        case IPPROTO_ICMP:
            if (l4_len >= (int)sizeof(struct icmp))
            {
                const struct icmp *ic = (const struct icmp *)l4;
                printf(" | IPv4 %s -> %s ICMP type=%u code=%u\n",
                       src, dst, (unsigned)ic->icmp_type, (unsigned)ic->icmp_code);
            }
            else
            {
                printf(" | IPv4 %s -> %s ICMP (trunc) len=%d\n", src, dst, length);
            }
            break;
        default:
            printf(" | IPv4 %s -> %s proto=%u len=%d\n",
                   src, dst, (unsigned)ip->ip_p, length);
            break;
        }
    }
    else if (eth_type == ETHERTYPE_IPV6)
    {
        // Minimal IPv6 note; full decode can be added later
        printf(" | IPv6 len=%d\n", pay_len);
    }
    else
    {
        printf(" | ethertype 0x%04x len=%d\n", eth_type, pay_len);
    }
}
