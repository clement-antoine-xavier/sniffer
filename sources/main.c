#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <errno.h>

#include "bpf_utils.h"
#include "packet_printer.h"

void print_usage(const char *prog_name)
{
    printf("Usage: %s -i <interface> [OPTIONS]\n", prog_name);
    printf("Options:\n");
    printf("  -i <interface>  Network interface to capture on (required)\n");
    printf("  -x              Enable hex dump output (summary + hex)\n");
    printf("  -p on|off       Enable or disable promiscuous mode (default: on)\n");
    printf("  --ipv6          Enable detailed IPv6 parsing\n");
}

int main(int argc, char *argv[])
{
    char *interface = NULL;
    int opt;
    int hex_output = 0;
    int promisc = 1;

    while ((opt = getopt(argc, argv, "i:xp:")) != -1)
    {
        switch (opt)
        {
        case 'i':
            interface = optarg;
            break;
        case 'x':
            hex_output = 1;
            break;
        case 'p':
            if (strcmp(optarg, "on") == 0)
                promisc = 1;
            else if (strcmp(optarg, "off") == 0)
                promisc = 0;
            else
            {
                fprintf(stderr, "Invalid value for -p: %s (use 'on' or 'off')\n", optarg);
                print_usage(argv[0]);
                exit(1);
            }
            break;
        default:
            print_usage(argv[0]);
            exit(1);
        }
    }

    if (interface == NULL)
    {
        print_usage(argv[0]);
        return 1;
    }

    struct timeval rto = {.tv_sec = 1, .tv_usec = 0};
    int bpf_fd = bpf_open_and_bind(interface, promisc, 1, 1, &rto);
    if (bpf_fd < 0)
    {
        perror("bpf_open_and_bind");
        return 1;
    }

    unsigned int bpf_buf_len = bpf_get_buffer_len(bpf_fd);
    if (bpf_buf_len == 0)
    {
        perror("bpf_get_buffer_len");
        close(bpf_fd);
        return 1;
    }

    u_char *buffer = (u_char *)malloc(bpf_buf_len);
    if (!buffer)
    {
        fprintf(stderr, "malloc failed for BPF buffer of size %u\n", bpf_buf_len);
        exit(1);
    }
    printf("Sniffing on interface %s... (buffer %u bytes, promisc=%s, hex=%s)\n",
           interface, bpf_buf_len,
           promisc ? "on" : "off",
           hex_output ? "on" : "off");

    void (*callback)(const u_char *, int) = hex_output ? print_packet_both : print_packet_summary;

    while (1)
    {
        int length = (int)bpf_read(bpf_fd, buffer, bpf_buf_len);
        if (length < 0)
        {
            fprintf(stderr, "read failed: %s (errno=%d)\n", strerror(errno), errno);
            exit(1);
        }

        if (length == 0)
            continue;

        bpf_process_buffer(buffer, length, callback);
    }

    close(bpf_fd);
    free(buffer);
    return 0;
}
