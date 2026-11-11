/* Read-only Darwin socket buffer snapshots. Build against the installed SDK. */
#include <arpa/inet.h>
#include <errno.h>
#include <libproc.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/proc_info.h>
#include <sys/time.h>

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: sample_socket_queues PID\n"); return 2; }
    char *end;
    long pid = strtol(argv[1], &end, 10);
    if (*end || pid <= 0 || pid > 2147483647) return 2;
    int size = proc_pidinfo((int)pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (size <= 0) { perror("proc_pidinfo size"); return 1; }
    size += 128 * (int)sizeof(struct proc_fdinfo);
    struct proc_fdinfo *fds = malloc((size_t)size);
    if (!fds) return 1;
    int count = proc_pidinfo((int)pid, PROC_PIDLISTFDS, 0, fds, size);
    if (count <= 0) { perror("proc_pidinfo list"); free(fds); return 1; }
    struct timeval tv;
    gettimeofday(&tv, NULL);
    for (int i = 0; i < count / (int)sizeof(*fds); i++) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
        struct socket_fdinfo info;
        int n = proc_pidfdinfo((int)pid, (int)fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info));
        if (n != sizeof(info)) continue; /* fd may close between calls */
        const struct socket_info *s = &info.psi;
        if (s->soi_kind != SOCKINFO_TCP) continue;
        const struct tcp_sockinfo *tcp = &s->soi_proto.pri_tcp;
        const struct in_sockinfo *in = &tcp->tcpsi_ini;
        char local[INET6_ADDRSTRLEN], remote[INET6_ADDRSTRLEN];
        const void *la, *ra;
        if (s->soi_family == AF_INET) {
            la = &in->insi_laddr.ina_46.i46a_addr4;
            ra = &in->insi_faddr.ina_46.i46a_addr4;
        } else if (s->soi_family == AF_INET6) {
            la = &in->insi_laddr.ina_6; ra = &in->insi_faddr.ina_6;
        } else continue;
        if (!inet_ntop(s->soi_family, la, local, sizeof(local)) ||
            !inet_ntop(s->soi_family, ra, remote, sizeof(remote))) continue;
        printf("{\"time\":%ld.%06d,\"pid\":%ld,\"fd\":%u,\"generation\":%llu,"
               "\"local\":\"%s\",\"local_port\":%u,\"remote\":\"%s\",\"remote_port\":%u,"
               "\"state\":%d,\"send_buffer_bytes\":%u,\"send_hiwat_bytes\":%u,"
               "\"receive_buffer_bytes\":%u,\"receive_hiwat_bytes\":%u,"
               "\"socket_options\":%u,\"socket_state\":%u,\"tcp_flags\":%u,\"mss\":%d}\n",
               tv.tv_sec, tv.tv_usec, pid, fds[i].proc_fd, (unsigned long long)in->insi_gencnt,
               local, ntohs((uint16_t)in->insi_lport), remote, ntohs((uint16_t)in->insi_fport),
               tcp->tcpsi_state, s->soi_snd.sbi_cc, s->soi_snd.sbi_hiwat,
               s->soi_rcv.sbi_cc, s->soi_rcv.sbi_hiwat, (unsigned short)s->soi_options,
               (unsigned short)s->soi_state, tcp->tcpsi_flags, tcp->tcpsi_mss);
    }
    free(fds);
    return 0;
}
