#pragma once

#include <sys/types.h>

void handle_ipv6_packet(const u_char *payload, int pay_len, int pkt_len);
