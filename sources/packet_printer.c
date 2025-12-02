#include "packet_printer.h"
#include "ethernet.h"
#include "ipv6.h"

#include <stdio.h>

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
    handle_ethernet_frame(packet, length);
}

void print_packet_both(const u_char *packet, int length)
{
    print_packet_summary(packet, length);
    print_packet_hex(packet, length);
}
