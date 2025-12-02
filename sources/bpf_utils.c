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

    // Query default buffer length before binding to interface
    unsigned int bpf_buf_len = 0;
    if (ioctl(bpf_fd, BIOCGBLEN, &bpf_buf_len) < 0)
        goto error;

    // Optionally set a specific buffer size (must be done before BIOCSETIF)
    // unsigned int desired_len = 32768;
    // if (ioctl(bpf_fd, BIOCSBLEN, &desired_len) < 0)
    //     goto error;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, interface, sizeof(ifr.ifr_name) - 1);

    if (ioctl(bpf_fd, BIOCSETIF, &ifr) < 0)
        goto error;

    // Query the data link type (DLT) for this interface
    unsigned int dlt = 0;
    if (ioctl(bpf_fd, BIOCGDLT, &dlt) < 0)
        goto error;

    // Enable "header complete" mode - BPF won't fill in link-level source address
    unsigned int hdrcomp = 1;
    if (ioctl(bpf_fd, BIOCSHDRCMPLT, &hdrcomp) < 0)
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

// Enable feedback mode to receive packets even when the buffer isn't full
// Note: BIOCFEEDBACK is not available on macOS, skip this setting
#ifdef BIOCFEEDBACK
    if (ioctl(bpf_fd, BIOCFEEDBACK, &yes) < 0)
    {
        // Ignore error if not supported
    }
#endif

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

unsigned int bpf_get_data_link_type(int bpf_fd)
{
    unsigned int dlt = 0;
    if (ioctl(bpf_fd, BIOCGDLT, &dlt) < 0)
        return 0;
    return dlt;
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

void bpf_process_buffer(const u_char *buffer, int read_len, void (*on_packet)(const u_char *packet, int length))
{
    if (!buffer || read_len <= 0 || !on_packet)
        return;

    const u_char *ptr = buffer;
    const u_char *end = buffer + read_len;

    while (ptr < end)
    {
        // Ensure we have enough space for BPF header
        if (end - ptr < (int)sizeof(struct bpf_hdr))
            break;

        const struct bpf_hdr *bh = (const struct bpf_hdr *)ptr;

        // Validate header length
        if (bh->bh_hdrlen <= 0 || bh->bh_hdrlen > (end - ptr))
            break;

        const u_char *pkt = ptr + bh->bh_hdrlen;
        int caplen = (int)bh->bh_caplen;

        // Validate capture length
        if (caplen < 0 || pkt + caplen > end)
            break;

        on_packet(pkt, caplen);

        ptr += BPF_WORDALIGN(bh->bh_hdrlen + bh->bh_caplen);
    }
}
