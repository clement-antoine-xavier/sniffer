#include "bpf_utils.h"

#include <errno.h>
#include <fcntl.h>
#include <net/bpf.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <unistd.h>

int bpf_open_and_bind(const char *interface,
                      int promisc,
                      int seesent,
                      int immediate,
                      const struct timeval *read_timeout)
{
    if (!interface)
    {
        errno = EINVAL;
        return -1;
    }

    int bpf_fd = -1;
    char dev[32];
    for (int i = 0; i < 256; i++)
    {
        snprintf(dev, sizeof(dev), "/dev/bpf%d", i);
        bpf_fd = open(dev, O_RDWR);
        if (bpf_fd >= 0)
            break;
    }
    if (bpf_fd < 0)
        return -1;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, interface, sizeof(ifr.ifr_name));

    if (ioctl(bpf_fd, BIOCSETIF, &ifr) < 0)
        goto error;

    if (promisc)
    {
        if (ioctl(bpf_fd, BIOCPROMISC, NULL) < 0)
            goto error;
    }

    unsigned int yes = 1;
    if (seesent)
    {
        if (ioctl(bpf_fd, BIOCSSEESENT, &yes) < 0)
            goto error;
    }

    if (read_timeout)
    {
        if (ioctl(bpf_fd, BIOCSRTIMEOUT, (void *)read_timeout) < 0)
            goto error;
    }

    if (immediate)
    {
        if (ioctl(bpf_fd, BIOCIMMEDIATE, &yes) < 0)
            goto error;
    }

    return bpf_fd;

error:
    {
        int saved = errno;
        close(bpf_fd);
        errno = saved;
        return -1;
    }
}

unsigned int bpf_get_buffer_len(int bpf_fd)
{
    unsigned int bpf_buf_len = 0;
    if (ioctl(bpf_fd, BIOCGBLEN, &bpf_buf_len) < 0)
        return 0;
    return bpf_buf_len;
}

ssize_t bpf_read(int bpf_fd, u_char *buffer, size_t buf_len)
{
    ssize_t n;
    do
    {
        n = read(bpf_fd, buffer, buf_len);
    } while (n < 0 && errno == EINTR);
    return n;
}

void bpf_process_buffer(const u_char *buffer, int read_len,
                        void (*on_packet)(const u_char *packet, int length))
{
    if (!buffer || read_len <= 0 || !on_packet)
        return;

    const u_char *ptr = buffer;
    const u_char *end = buffer + read_len;

    while (ptr < end)
    {
        if (end - ptr < (int)sizeof(struct bpf_hdr))
            break;

        const struct bpf_hdr *bh = (const struct bpf_hdr *)ptr;
        if (bh->bh_hdrlen <= 0)
            break;

        const u_char *pkt = ptr + bh->bh_hdrlen;
        int caplen = (int)bh->bh_caplen;
        if (pkt + caplen > end)
            break;

        on_packet(pkt, caplen);

        ptr += BPF_WORDALIGN(bh->bh_hdrlen + bh->bh_caplen);
    }
}
