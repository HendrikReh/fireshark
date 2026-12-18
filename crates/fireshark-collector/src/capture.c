// This is the only process that opens a live interface. No packet parsing,
// storage, user code or remote control lives here. The parent owns stdin.
#include <pcap/pcap.h>
#include <net/if.h>
#include <poll.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static int supported(int dlt) {
    switch (dlt) {
    case DLT_EN10MB: return 1;
    case DLT_NULL: return 0;
    case DLT_LOOP: return 108;
    case DLT_RAW: return 101;
    default: return -1;
    }
}

// Five native-endian u64 words. This protocol never leaves the local pipe.
static int emit(uint64_t kind, uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    uint64_t row[5] = {kind,a,b,c,d};
    return fwrite(row, sizeof(row), 1, stdout)==1 ? 0 : -1;
}

static int stats(pcap_t *handle) {
    struct pcap_stat s = {0};
    int available = pcap_stats(handle, &s)==0;
    return emit(2,available,s.ps_recv,s.ps_drop,s.ps_ifdrop) || fflush(stdout);
}

int fs_capture(const char *device, const char *bpf, int snap, uint32_t seconds,
               uint64_t limit, int check_only) {
    char error[PCAP_ERRBUF_SIZE] = {0};
    if (!check_only && (geteuid()==0 || geteuid()!=getuid() || getegid()!=getgid()
                        || !if_nametoindex(device))) return 10;
    pcap_t *handle=check_only ? pcap_open_dead(DLT_EN10MB,snap) : pcap_create(device,error);
    if (!handle) return 11;
    int result=12;
    if (!check_only && (pcap_set_promisc(handle,0) || pcap_set_snaplen(handle,snap)
        || pcap_set_timeout(handle,250) || pcap_activate(handle)<0)) goto done;
    int link=supported(pcap_datalink(handle));
    if (link<0) { result=13; goto done; }
    struct bpf_program program;
    if (pcap_compile(handle,&program,bpf,1,PCAP_NETMASK_UNKNOWN)<0) { result=14; goto done; }
    int installed=check_only || pcap_setfilter(handle,&program)==0;
    pcap_freecode(&program);
    if (check_only) { result=0; goto done; }
    int fd=pcap_get_selectable_fd(handle);
    if (!installed || fd<0 || pcap_setnonblock(handle,1,error)<0) {result=15;goto done;}
    result=16;
    if (emit(0,link,0,0,0) || fflush(stdout)) goto done;
    struct pollfd watches[2]={{STDIN_FILENO,POLLIN,0},{fd,POLLIN,0}};
    struct timespec begin, now;
    if (clock_gettime(CLOCK_MONOTONIC,&begin)) goto done;
    time_t last=begin.tv_sec;
    uint64_t count=0;
    while (!limit || count<limit) {
        if (clock_gettime(CLOCK_MONOTONIC,&now)) goto done;
        if (now.tv_sec-begin.tv_sec>seconds ||
            (now.tv_sec-begin.tv_sec==seconds && now.tv_nsec>=begin.tv_nsec)) break;
        if (now.tv_sec!=last) {
            if (stats(handle)) goto done;
            last=now.tv_sec;
        }
        // Check the supervisor even under sustained load. Nonblocking reads
        // after a timeout also handle BPF buffers that are only partly full.
        int ready=poll(watches,2,0);
        if (ready<0 && errno==EINTR) continue;
        if (ready<0 || watches[1].revents&(POLLERR|POLLHUP|POLLNVAL)) goto done;
        if (watches[0].revents) break;
        int n=0;
        for (; n<128 && (!limit || count<limit); n++) {
            struct pcap_pkthdr *h;
            const unsigned char *data;
            int rc=pcap_next_ex(handle,&h,&data);
            if (!rc) break;
            if (rc<0 || h->caplen>(uint32_t)snap || h->caplen>h->len) goto done;
            if (emit(1,h->ts.tv_sec,h->ts.tv_usec,h->caplen,h->len) ||
                fwrite(data,1,h->caplen,stdout)!=h->caplen) goto done;
            count++;
        }
        if (fflush(stdout)) goto done;
        if (n<128 && (!limit || count<limit)) {
            int rc=poll(watches,2,250);
            if (rc<0 && errno!=EINTR) goto done;
            if (rc>0 && watches[0].revents) break;
        }
    }
    if (!stats(handle) && !emit(3,count,0,0,0) && !fflush(stdout)) result=0;
done:
    pcap_close(handle);
    return result;
}
