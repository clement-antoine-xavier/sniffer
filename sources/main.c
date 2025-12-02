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
    printf("Usage: %s -i <interface>\n", prog_name);
}

// main orchestrates argument parsing and the capture loop using helpers

int main(int argc, char *argv[])
{
    char *interface = NULL;
    int opt;

    while ((opt = getopt(argc, argv, "i:")) != -1)
    {
        switch (opt)
        {
        case 'i':
            interface = optarg;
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

    int bpf_fd = bpf_open_and_bind(interface);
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
    printf("Sniffing on interface %s... (buffer %u bytes)\n", interface, bpf_buf_len);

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

        bpf_process_buffer(buffer, length, print_packet_summary);
    }

    close(bpf_fd);
    free(buffer);
    return 0;
}
