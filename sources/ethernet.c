#include "ethernet.h"
#include "ipv4.h"
#include "ipv6.h"
#include "arp.h"

#include <stdio.h>
#include <arpa/inet.h>
#include <net/ethernet.h>

static void print_mac(const u_char *m)
{
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           m[0], m[1], m[2], m[3], m[4], m[5]);
}

static void handle_ether_other(const u_char *payload, int pay_len, int pkt_len)
{
    (void)payload;
    (void)pkt_len;
    printf(" | ethertype ? len=%d\n", pay_len);
}

typedef void (*ether_handler_t)(const u_char *payload, int pay_len, int pkt_len);

typedef struct
{
    uint16_t eth_type;
    ether_handler_t handler;
} ether_entry_t;

static const ether_entry_t ether_handlers[] = {
    {ETHERTYPE_IP, handle_ipv4_packet},
    {ETHERTYPE_IPV6, handle_ipv6_packet},
    {ETHERTYPE_ARP, handle_arp_packet},
    {ETHERTYPE_REVARP, handle_arp_packet},
};

void handle_ethernet_frame(const u_char *packet, int length)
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

    ether_handler_t handler = handle_ether_other;
    for (size_t i = 0; i < sizeof(ether_handlers) / sizeof(ether_handlers[0]); i++)
    {
        if (ether_handlers[i].eth_type == eth_type)
        {
            handler = ether_handlers[i].handler;
            break;
        }
    }
    handler(payload, pay_len, length);
}
