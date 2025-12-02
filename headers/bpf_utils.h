#pragma once

#include <sys/types.h>
#include <sys/time.h>

#ifdef __cplusplus
extern "C"
{
#endif

    int bpf_open_and_bind(const char *interface,
                          int promisc,
                          int seesent,
                          int immediate,
                          const struct timeval *read_timeout);
    unsigned int bpf_get_buffer_len(int bpf_fd);
    ssize_t bpf_read(int bpf_fd, u_char *buffer, size_t buf_len);
    void bpf_process_buffer(const u_char *buffer, int read_len,
                            void (*on_packet)(const u_char *packet, int length));

#ifdef __cplusplus
}
#endif
