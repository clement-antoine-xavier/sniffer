#include "arp.h"

#include <stdio.h>
#include <arpa/inet.h>
#include <net/if_arp.h>
#include <netinet/if_ether.h>

static void print_mac(const u_char *m)
{
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           m[0], m[1], m[2], m[3], m[4], m[5]);
}

void handle_arp_packet(const u_char *payload, int pay_len, int pkt_len)
{
    if (pay_len < (int)sizeof(struct ether_arp))
    {
        printf(" | ARP (truncated) len=%d\n", pay_len);
        return;
    }

    const struct ether_arp *arp = (const struct ether_arp *)payload;
    uint16_t op = ntohs(arp->arp_op);

    const char *op_str;
    switch (op)
    {
    case ARPOP_REQUEST:
        op_str = "REQUEST";
        break;
    case ARPOP_REPLY:
        op_str = "REPLY";
        break;
    case ARPOP_REVREQUEST:
        op_str = "RARP REQUEST";
        break;
    case ARPOP_REVREPLY:
        op_str = "RARP REPLY";
        break;
    default:
        op_str = "UNKNOWN";
        break;
    }

    printf(" | ARP %s ", op_str);

    // Sender hardware address
    print_mac(arp->arp_sha);

    // Sender protocol address (IPv4)
    char spa[INET_ADDRSTRLEN];
    char tpa[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, arp->arp_spa, spa, sizeof(spa));
    inet_ntop(AF_INET, arp->arp_tpa, tpa, sizeof(tpa));

    printf(" %s -> ", spa);

    // Target hardware address
    print_mac(arp->arp_tha);
    printf(" %s len=%d\n", tpa, pkt_len);
}
