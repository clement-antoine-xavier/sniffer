#pragma once

#include <sys/types.h>

void handle_ethernet_frame(const u_char *packet, int length);
