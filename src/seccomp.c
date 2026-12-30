#define _GNU_SOURCE
#if HAVE_CONFIG_H
#include "config.h"
#endif

#include "arping.h"
#include "cast.h"

#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>

#define UNUSED(x) (void)(x)

#if !USE_SECCOMP
void
drop_seccomp(int libnet_fd, int pcap_fd, int random_fd)
{
        UNUSED(libnet_fd);
        UNUSED(pcap_fd);
        UNUSED(random_fd);
        if (verbose > 2) {
                printf("arping: seccomp support not built in, skipping\n");
        }
}
#else
#include <seccomp.h>

/**
 * Allow syscall by name.
 *
 * If there's no such syscall, that's fine.
 *
 * If allowing this syscall fails, then log verbose error.
 */
static void
seccomp_allow(scmp_filter_ctx ctx, const char* name)
{
        const int resolved = seccomp_syscall_resolve_name(name);
        if (resolved == __NR_SCMP_ERROR) {
                if (verbose) {
                        fprintf(stderr,
                                "arping: seccomp can't resolve syscall %s:"
                                " skipping allowing that\n"
                                "arping: If arping fails, retry with -Z\n",
                                name);
                }
                return;
        }
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, resolved, 0)) {
                if (verbose) {
                        fprintf(stderr,
                                "arping: seccomp_rule_add_exact(%s): %s\n",
                                name, strerror(errno));
                }
        }
}

/**
 * Allow syscall by name if first arg is the given file descriptor.
 *
 * If there's no such syscall, that's fine.
 *
 * If allowing this syscall fails, then print warning to stderr. It's write(),
 * so this has to work.
 */
static void
seccomp_allow_fd(scmp_filter_ctx ctx, const char* name, int fd)
{
        const int resolved = seccomp_syscall_resolve_name(name);
        if (resolved == __NR_SCMP_ERROR) {
                if (verbose) {
                        fprintf(stderr,
                                "arping: seccomp can't resolve syscall %s:"
                                " skipping allowing that\n"
                                "arping: If arping fails, retry with -Z\n",
                                name);
                }
                return;
        }
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, resolved, 1,
                             SCMP_A0(SCMP_CMP_EQ, cast_int_ulong(fd, NULL)))) {
                fprintf(stderr, "arping: seccomp_rule_add(%s for fd %d)",
                        name, fd);
        }
}

/**
 * Allow one ioctl() request on the given file descriptor.
 *
 * Sending packets depends on this, so failing to allow it is fatal.
 */
static void
seccomp_allow_ioctl(scmp_filter_ctx ctx, int fd, unsigned long request)
{
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(ioctl), 2,
                             SCMP_A0(SCMP_CMP_EQ, cast_int_uint(fd, NULL)),
                             SCMP_A1(SCMP_CMP_EQ, request))) {
                fprintf(stderr,
                        "arping: seccomp_rule_add(ioctl %#lx for fd %d) failed\n",
                        request, fd);
                arping_exit(1);
        }
}

/**
 * Allow private anonymous memory mappings, but not executable or file-backed
 * mappings.
 *
 * mprotect() is not allowed at all, so there's no way to make the memory
 * executable later either. Requiring MAP_PRIVATE | MAP_ANONYMOUS ensures
 * mmap() cannot read or modify inherited file descriptors, which would
 * otherwise bypass the read() and write() file descriptor restrictions.
 */
static void
seccomp_allow_mmap(scmp_filter_ctx ctx)
{
#if defined(__s390__)
        // mmap() takes a pointer to its arguments, which a filter can't follow.
        seccomp_allow(ctx, "mmap");
#else
        const char* names[] = {
#if !defined(__i386__)
                // On i386 this has the same problem as on s390, but there libc
                // only uses mmap2().
                "mmap",
#endif
                "mmap2",
                NULL,
        };
        for (const char** name = names; *name; name++) {
                const int resolved = seccomp_syscall_resolve_name(*name);
                if (resolved == __NR_SCMP_ERROR) {
                        continue;
                }
                if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, resolved, 2,
                                     SCMP_A2(SCMP_CMP_MASKED_EQ, PROT_EXEC, 0),
                                     SCMP_A3(SCMP_CMP_MASKED_EQ,
                                             MAP_TYPE | MAP_ANONYMOUS,
                                             MAP_PRIVATE | MAP_ANONYMOUS))) {
                        fprintf(stderr, "arping: seccomp_rule_add(%s) failed\n",
                                *name);
                }
        }
#endif
}

void
drop_seccomp(int libnet_fd, int pcap_fd, int random_fd)
{
        //scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ERRNO(13));
        scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL);
        if (!ctx) {
                perror("seccomp_init()");
                arping_exit(1);
        }

        //
        // Whitelist.
        //
        // Stat and write to stdout and stderr.
        seccomp_allow_fd(ctx, "statx", STDOUT_FILENO);
        seccomp_allow_fd(ctx, "fstat", STDOUT_FILENO);
        seccomp_allow_fd(ctx, "write", STDOUT_FILENO);
        seccomp_allow_fd(ctx, "write", STDERR_FILENO);

        // Libnet. It looks up the interface index for every packet sent.
        seccomp_allow_ioctl(ctx, libnet_fd, SIOCGIFINDEX);
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(sendto), 1, SCMP_A0(SCMP_CMP_EQ, cast_int_uint(libnet_fd, NULL)))) {
                perror("seccomp_rule_add(sendto libnet)");
                arping_exit(1);
        }

        // Libpcap. When the capture socket is readable but the next frame in
        // the ring is still being filled in, which happens when frames arrive
        // on several CPUs at once, pcap_dispatch() polls the socket itself.
        // If that reports an error, such as the interface going down, it asks
        // the socket and the interface what happened.
        seccomp_allow(ctx, "poll");
        seccomp_allow(ctx, "ppoll");
        seccomp_allow(ctx, "ppoll_time64");
        seccomp_allow_fd(ctx, "read", pcap_fd);
        seccomp_allow_fd(ctx, "recvfrom", pcap_fd);
        seccomp_allow_fd(ctx, "getsockopt", pcap_fd);
        seccomp_allow_fd(ctx, "getsockname", pcap_fd);
        seccomp_allow_ioctl(ctx, pcap_fd, SIOCGIFFLAGS);

        // Other.
        seccomp_allow(ctx, "select");
        seccomp_allow(ctx, "pselect6");
        seccomp_allow(ctx, "pselect6_time64");
        seccomp_allow(ctx, "rt_sigprocmask");
        seccomp_allow(ctx, "newfstatat");
        seccomp_allow(ctx, "exit_group");
        seccomp_allow(ctx, "rt_sigreturn");
        // On 32 bit x86 and ARM a handler installed with signal() returns
        // with sigreturn, not rt_sigreturn.
        seccomp_allow(ctx, "sigreturn");
        seccomp_allow(ctx, "clock_gettime64");
        seccomp_allow(ctx, "clock_nanosleep");
        seccomp_allow(ctx, "nanosleep");
        seccomp_allow(ctx, "clock_nanosleep_time64");
        seccomp_allow(ctx, "clock_gettime");
        seccomp_allow(ctx, "gettimeofday");
        // MAC pings generate a fresh ICMP identifier for every request.
        seccomp_allow(ctx, "getrandom");
        // Used where there is no getrandom(). -1 if it could not be opened.
        if (random_fd != -1) {
                seccomp_allow_fd(ctx, "read", random_fd);
        }

        // libseccomp cleanup and packet construction allocate and free memory.
        seccomp_allow(ctx, "brk");
        seccomp_allow_mmap(ctx);
        seccomp_allow(ctx, "munmap");

        // Load.
        if (seccomp_load(ctx)) {
                perror("seccomp_load()");
                arping_exit(1);
        }
        seccomp_release(ctx);
        if (verbose > 1) {
                printf("arping: Successfully applied seccomp policy\n");
        }
}
#endif
/* ---- Emacs Variables ----
 * Local Variables:
 * c-basic-offset: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vim: ts=8 sw=8
 */
