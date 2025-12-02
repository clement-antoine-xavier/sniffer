#pragma once

#include <sys/types.h>

void print_packet_hex(const u_char *packet, int length);

// Decode and print a one-line summary of Ethernet/IPv4/TCP/UDP/ICMP packets
void print_packet_summary(const u_char *packet, int length);

// Print summary then hex dump
void print_packet_both(const u_char *packet, int length);

// Configure printer behavior (e.g., enable detailed IPv6 parsing)
void packet_printer_set_options(int ipv6_detail);
