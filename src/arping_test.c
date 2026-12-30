/* arping/src/arping_test.c
 *
 *  Copyright (C) 2015-2019 Thomas Habets <thomas@habets.se>
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License along
 *  with this program; if not, write to the Free Software Foundation, Inc.,
 *  51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */
#define _GNU_SOURCE
#include"config.h"
#include<assert.h>
#include<errno.h>
#include<fcntl.h>
#include<inttypes.h>
#include<poll.h>
#include<pthread.h>
#include<stdio.h>
#include<stdlib.h>
#include<signal.h>
#include<sys/ioctl.h>
#include<sys/mman.h>
#include<sys/socket.h>
#include<net/if.h>
#include<sys/wait.h>
#include<time.h>
#if HAVE_SYS_SYSCALL_H
#include<sys/syscall.h>
#endif

#include<check.h>
#include<libnet.h>
#include<pcap.h>

#include"arping.h"
#include"cast.h"

#ifndef ETH_ALEN
#define ETH_ALEN 6
#endif

extern libnet_t* libnet;
extern int mock_libnet_lo_ok;
extern int mock_libnet_null_ok;

void strip_newline(char* s);


/**
 *
 */
static void
xclose(int* fd)
{
        if (0 > close(*fd)) {
                fprintf(stderr, "close(%d): %s", *fd, strerror(errno));
                *fd = -1;
        }
}

struct captured_output {
        int saved_fd;  // Old fd, will be dup2()ed back in place when done.
        int fno;       // Overridden fd (e.g. stdout or stderr).
        int reader_fd; // Reader end of the pipe.
        char* buffer;  // Output buffer.
        size_t bufsize; // Buffer size.
        pthread_t thread;  // Reader thread.
};

/**
 * Helper function for stdout/stderr catching.
 *
 * This is the main() for the thread that reads from the fake stdout pipe
 * and writes into the buffer.
 *
 */
static void*
read_main(void* p)
{
        struct captured_output* out = p;
        char *cur = out->buffer;

        for (;;) {
                const size_t to_read = out->bufsize - (size_t)(cur - out->buffer);
                const ssize_t n = read(out->reader_fd, cur, to_read);
                if (n > 0) {
                        cur += n;
                }
                if (n == 0) {
                        return NULL;
                }
        }
}

/**
 * Helper function to capture stdout/stderr output.
 *
 * Args:
 *   fd:  The fd to capture.
 * Returns:
 *   A structure to be used as a handle. Only thing caller should do with
 *   this structure is call stop_capture(), read its .buffer member, and
 *   uncapture().
 */
static struct captured_output*
capture(int fd)
{
        struct captured_output* out;

        out = calloc(1, sizeof(struct captured_output));
        fail_if(out == NULL);

        out->fno = fd;
        out->saved_fd = dup(fd);
        out->bufsize = 1024*100;
        out->buffer = calloc(1, out->bufsize);

        fail_if(0 > out->saved_fd);
        fail_if(out->buffer == NULL);

        // set up pipe
        int fds[2];
        fail_if(0 > pipe(fds));
        fail_if(0 > dup2(fds[1], fd));
        out->reader_fd = fds[0];
        xclose(&fds[1]);

        fail_if(pthread_create(&out->thread, NULL, read_main, (void*)out));
        return out;
}

/**
 * Helper function to capture stdout/stderr output.
 *
 * Stop capture, so that .buffer becomes readable.
 */
static void
stop_capture(struct captured_output* out)
{
        fail_if(0 > dup2(out->saved_fd, out->fno));
        xclose(&out->saved_fd);
        fail_if(pthread_join(out->thread, NULL));
        xclose(&out->reader_fd);
}

/**
 * Helper function to capture stdout/stderr output.
 *
 * Deallocate buffer. stop_capture() must be called before uncapture().
 */
static void
uncapture(struct captured_output* out)
{
        free(out->buffer);
        out->buffer = NULL;
        free(out);
}

static uint8_t*
mkpacket(struct pcap_pkthdr* pkthdr)
{
        uint8_t* packet = calloc(1, 1500);
        fail_if(packet == NULL);

        struct libnet_802_3_hdr* heth;
        struct libnet_arp_hdr* harp;

        // Set up ethernet header
        heth = (void*)packet;
        memcpy(heth->_802_3_dhost, "\x11\x22\x33\x44\x55\x66", 6);
        memcpy(heth->_802_3_shost, "\x77\x88\x99\xaa\xbb\xcc", 6);
        heth->_802_3_len = 0;  // FIXME: is this correct?

        // Set up ARP header.
        harp = (void*)((char*)heth + LIBNET_ETH_H);
        harp->ar_hln = 6;
        harp->ar_pln = 4;
        harp->ar_hrd = htons(ARPHRD_ETHER);
        harp->ar_op = htons(ARPOP_REPLY);
        harp->ar_pro = htons(ETHERTYPE_IP);

        memcpy((char*)harp + LIBNET_ARP_H, heth->_802_3_shost, 6);
        memcpy((char*)harp + LIBNET_ARP_H + harp->ar_hln, &dstip, 4);

        memcpy((char*)harp + LIBNET_ARP_H
               + harp->ar_hln
               + harp->ar_pln, heth->_802_3_dhost, 6);
        memcpy((char*)harp + LIBNET_ARP_H
               + harp->ar_hln
               + harp->ar_pln
               + harp->ar_hln, &srcip, 4);

        pkthdr->ts.tv_sec = time(NULL);
        pkthdr->ts.tv_usec = 0;
        pkthdr->len = 60;
        pkthdr->caplen = 60;

        return packet;
}

static void
dump_packet(uint8_t* packet, uint32_t len)
{
        uint32_t c;
        for (c = 0; c < len; c++) {
                fprintf(stderr, "0x%.2x, ", (int)packet[c]);
                if (!((c+1) % 10)) {
                        fprintf(stderr, "\n");
                }
        }
        fprintf(stderr, "\n");
}

START_TEST(test_mkpacket)
{
        uint8_t correct_packet[] = {
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
                0xbb, 0xcc, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04,
                0x00, 0x02, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0x12, 0x34,
                0x56, 0x78, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x87, 0x65,
                0x43, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        };
        struct pcap_pkthdr pkthdr;
        dstip = htonl(0x12345678);
        srcip = htonl(0x87654321);

        uint8_t* packet = mkpacket(&pkthdr);
        fail_if(packet == NULL);
        fail_unless(pkthdr.caplen == 60);
        if (memcmp(packet, correct_packet, pkthdr.caplen)) {
                dump_packet(packet, pkthdr.caplen);
        }
        fail_unless(!memcmp(packet, correct_packet, pkthdr.caplen));
        free(packet);
} END_TEST


// Received uninteresting packet, should not record anything.
START_TEST(pingip_uninteresting_packet)
{
        struct pcap_pkthdr pkthdr = {0};
        uint8_t* packet;
        struct libnet_arp_hdr* harp;

        unsigned int prev_numrecvd = numrecvd;
        struct captured_output* sout;

        // Completely broken packet.
        packet = calloc(1, 1500);
        sout = capture(STDOUT_FILENO);
        pingip_recv(NULL, &pkthdr, packet);
        stop_capture(sout);
        fail_unless(strlen(sout->buffer) == 0);
        fail_unless(prev_numrecvd == numrecvd);
        uncapture(sout);
        free(packet);

        // Not ETHERTYPE_IP.
        packet = mkpacket(&pkthdr);
        harp = (void*)((char*)packet + LIBNET_ETH_H);
        harp->ar_pro = 0;
        sout = capture(STDOUT_FILENO);
        pingip_recv(NULL, &pkthdr, packet);
        stop_capture(sout);
        fail_unless(prev_numrecvd == numrecvd);
        fail_unless(strlen(sout->buffer) == 0);
        uncapture(sout);
        free(packet);

        // Not ARPHRD_ETHER
        packet = mkpacket(&pkthdr);
        harp = (void*)((char*)packet + LIBNET_ETH_H);
        harp->ar_hrd = 0;
        sout = capture(STDOUT_FILENO);
        pingip_recv(NULL, &pkthdr, packet);
        stop_capture(sout);
        fail_unless(prev_numrecvd == numrecvd);
        fail_unless(strlen(sout->buffer) == 0);
        uncapture(sout);
        free(packet);

        // Wrong dstip
        if (0) {
                uint32_t wrongip = 123;
                packet = mkpacket(&pkthdr);
                harp = (void*)((char*)packet + LIBNET_ETH_H);
                memcpy((char*)harp + harp->ar_hln + LIBNET_ARP_H, &wrongip, 4);
                sout = capture(STDOUT_FILENO);
                pingip_recv(NULL, &pkthdr, packet);
                stop_capture(sout);
                fail_unless(prev_numrecvd == numrecvd);
                fail_unless(strlen(sout->buffer) == 0);
                uncapture(sout);
                free(packet);
        }

        // Short packet.
        packet = mkpacket(&pkthdr);
        pkthdr.caplen = pkthdr.len = 41;
        sout = capture(STDOUT_FILENO);
        pingip_recv(NULL, &pkthdr, packet);
        stop_capture(sout);
        fail_unless(prev_numrecvd == numrecvd);
        fail_unless(strlen(sout->buffer) == 0);
        uncapture(sout);
        free(packet);

        // Short captured packet.
        packet = mkpacket(&pkthdr);
        pkthdr.caplen = 41;
        sout = capture(STDOUT_FILENO);
        pingip_recv(NULL, &pkthdr, packet);
        stop_capture(sout);
        fail_unless(prev_numrecvd == numrecvd);
        fail_unless(strlen(sout->buffer) == 0);
        uncapture(sout);
        free(packet);

        // Wrong length of hardware address.
        {
                uint8_t packet[] = {
                        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, // dst
                        0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, // src
                        0x00, 0x00, // type
                        0x00, 0x01, // hardware
                        0x08, 0x00, // protocol
                        0x04, 0x04, // lengths (for this test length is wrong)
                        0x00, 0x02, // operator

                        0x77, 0x88, 0x99, 0xaa, // sender (wrong length for test)
                        0x12, 0x34, 0x56, 0x78, // sender protocol address

                        0x11, 0x22, 0x33, 0x44, // receiver (wrong length for test)
                        0x87, 0x65, 0x43, 0x21, // receiver protocol address

                        0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00,
                        0x6f, 0xa8, 0x58, 0x63,
        };
                pkthdr.len = 60;
                pkthdr.caplen = 60;
                sout = capture(STDOUT_FILENO);
                pingip_recv(NULL, &pkthdr, packet);
                stop_capture(sout);
                fail_unless(strlen(sout->buffer) == 0, sout->buffer);
                fail_unless(prev_numrecvd == numrecvd);
                uncapture(sout);
        }

        // Wrong length of protocol address.
        packet = mkpacket(&pkthdr);
        ((struct libnet_arp_hdr*)((char*)packet + LIBNET_ETH_H))->ar_pln = 6;
        sout = capture(STDOUT_FILENO);
        pingip_recv(NULL, &pkthdr, packet);
        stop_capture(sout);
        fail_unless(prev_numrecvd == numrecvd);
        fail_unless(strlen(sout->buffer) == 0);
        uncapture(sout);
        free(packet);
} END_TEST

// Received reply that actually matches. Things should happen.
START_TEST(pingip_interesting_packet)
{
        struct pcap_pkthdr pkthdr;
        extern uint8_t srcmac[ETH_ALEN];
        memcpy(srcmac, "\x11\x22\x33\x44\x55\x66", ETH_ALEN);
        uint8_t packet[] = {
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, // dst
                0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, // src
                0x00, 0x00, // type
                0x00, 0x01, // hardware
                0x08, 0x00, // protocol
                0x06, 0x04, // lengths
                0x00, 0x02, // operator

                0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, // sender
                0x12, 0x34, 0x56, 0x78, // sender protocol address

                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, // receiver
                0x87, 0x65, 0x43, 0x21, // receiver protocol address

                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x6f, 0xa8, 0x58, 0x63,
        };
        numrecvd = 0;
        unsigned int prev_numrecvd = numrecvd;

        dstip = htonl(0x12345678);

        srcip = htonl(0x87654321);
        pkthdr.ts.tv_sec = time(NULL);
        pkthdr.ts.tv_usec = 0;
        pkthdr.len = 60;
        pkthdr.caplen = 60;

        struct captured_output *sout;

        // First ping.
        const char* correct0 =
                        "60 bytes from 77:88:99:aa:bb:cc (18.52.86.120): "
                        "index=0 time=";
        sout = capture(STDOUT_FILENO);
        pingip_recv(NULL, &pkthdr, packet);
        stop_capture(sout);

        char* emsg = NULL;
        fail_unless(0 < asprintf(&emsg, "Captured: <%s> (%zu), want   <%s> %zu\n",
                         sout->buffer, strlen(sout->buffer),
                                 correct0, strlen(correct0)));
        fail_unless(!strncmp(sout->buffer, correct0, strlen(correct0)), emsg);
        uncapture(sout);
        free(emsg);

        // Check numrecvd incremented.
        ck_assert_int_eq(numrecvd, prev_numrecvd + 1);

        pingip_recv(NULL, &pkthdr, packet);
        // Check that numrecvd is incremented second time.
        ck_assert_int_eq(numrecvd,prev_numrecvd + 2);
} END_TEST

START_TEST(strip_newline_test)
{
        const char *tests[][2] = {
                {"", ""},
                {"\n", ""},
                {"\n\n\n", ""},
                {"foo", "foo"},
                {"foo\n", "foo"},
                {"foo\n\n\n", "foo"},
                {NULL, NULL},
        };
        int c;
        for (c = 0; tests[c][0]; c++){
                char buf[128];
                xsnprintf(buf, sizeof(buf), "%s", tests[c][0]);
                strip_newline(buf);
                fail_unless(!strcmp(buf, tests[c][1]));
        }
} END_TEST

START_TEST(get_mac_addr_success)
{
        const char *tests[][2] = {
                // Null.
                {"0000.0000.0000", "\x00\x00\x00\x00\x00\x00"},
                {"00:00:00:00:00:00", "\x00\x00\x00\x00\x00\x00"},
                {"00-00-00-00-00-00", "\x00\x00\x00\x00\x00\x00"},

                // Broadcast.
                {"FFFF.FFFF.FFFF", "\xFF\xFF\xFF\xFF\xFF\xFF"},
                {"FF:FF:FF:FF:FF:FF", "\xFF\xFF\xFF\xFF\xFF\xFF"},
                {"FF-FF-FF-FF-FF-FF", "\xFF\xFF\xFF\xFF\xFF\xFF"},

                // Normal looking.
                {"1122.3344.5566", "\x11\x22\x33\x44\x55\x66"},
                {"11:22:33:44:55:66", "\x11\x22\x33\x44\x55\x66"},
                {"11-22-33-44-55-66", "\x11\x22\x33\x44\x55\x66"},

                // Has some zeroes.
                {"1100.0000.5566", "\x11\x00\x00\x00\x55\x66"},
                {"11:00:00:00:55:66", "\x11\x00\x00\x00\x55\x66"},
                {"11-00-00-00-55-66", "\x11\x00\x00\x00\x55\x66"},
                {NULL, NULL},
        };
        int c;
        for (c = 0; tests[c][0]; c++){
                uint8_t buf[6];
                fail_unless(get_mac_addr(tests[c][0], buf));
                fail_unless(!memcmp(buf, tests[c][1], 6));
        }
} END_TEST

START_TEST(get_mac_addr_fail)
{
        const char *tests[] = {
                "",
                "blaha",
                "11:22:33:44:55",
                "11:22:33:44:55:zz",
                "00:11:22:33:44:55:66",
                "00:11:22:33:44:55garbage",
                "112233:44:55:66:77:88",
                "123.456.789.0ab",
                "100:11:22:33:44:55",
                NULL,
        };
        int c;
        for (c = 0; tests[c]; c++){
                uint8_t buf[6];
                fail_if(get_mac_addr(tests[c], buf));
        }
} END_TEST

START_TEST(is_mac_addr_test)
{
        struct {
                const char* in;
                int expected;
        } tests[] = {
                {"00:11:22:33:44:55", 1},
                {"00-11-22-33-44-55", 1},
                {"1234.5678.90ab", 1},
                {"00:11:22:33:44:55:66", 0},
                {"00:11:22:33:44:55garbage", 0},
                {"112233:44:55:66:77:88", 0},
                {"123.456.789.0ab", 0},
                {"100:11:22:33:44:55", 0},
                {"2001:db8::1", 0},
                {"1.2.3.4:80", 0},
                {"", 0},
                {"blaha", 0},
                {NULL, 0},
        };
        int c;
        for (c = 0; tests[c].in; c++){
                if (tests[c].expected) {
                        fail_unless(is_mac_addr(tests[c].in));
                } else {
                        fail_if(is_mac_addr(tests[c].in));
                }
        }
} END_TEST

START_TEST(badarg_maxcount_neg)
{
        char* args[] = {
                "arping",
                "-c", "-1",
                "-h", // To exit cleanly.
                "dummy",
                NULL
        };
        arping_exit(arping_main(sizeof(args)/sizeof(char*)-1, args));
}

START_TEST(badarg_maxcount_nan)
{
        char* args[] = {
                "arping",
                "-c", "number",
                "-h", // To exit cleanly.
                "dummy",
                NULL
        };
        arping_exit(arping_main(sizeof(args)/sizeof(char*)-1, args));
}

START_TEST(badarg_maxcount_range)
{
        char* args[] = {
                "arping",
                "-c", "100000000000000000000000000000",
                "-h", // To exit cleanly.
                "dummy",
                NULL
        };
        arping_exit(arping_main(sizeof(args)/sizeof(char*)-1, args));
}

START_TEST(arg_maxcount_good)
{
        char* args[] = {
                "arping",
                "-c", "1",
                "-h", // To exit cleanly.
                "dummy",
                NULL
        };
        arping_exit(arping_main(sizeof(args)/sizeof(char*)-1, args));
}

START_TEST(arg_maxcount_hex)
{
        char* args[] = {
                "arping",
                "-c", "0xa",
                "-h", // To exit cleanly.
                "dummy",
                NULL
        };
        arping_exit(arping_main(sizeof(args)/sizeof(char*)-1, args));
}

START_TEST(badarg_packetwait_neg)
{
        char* args[] = {
                "arping",
                "-W", "-1",
                "-h", // To exit cleanly.
                "dummy",
                NULL
        };
        arping_exit(arping_main(sizeof(args)/sizeof(char*)-1, args));
}

START_TEST(badarg_packetwait_nan)
{
        char* args[] = {
                "arping",
                "-W", "huteosu",
                "-h", // To exit cleanly.
                "dummy",
                NULL
        };
        arping_exit(arping_main(sizeof(args)/sizeof(char*)-1, args));
}

START_TEST(badarg_packetwait_range)
{
        char* args[] = {
                "arping",
                "-W", "10000000000000000000000000000000000000000",
                "-h", // To exit cleanly.
                "dummy",
                NULL
        };
        arping_exit(arping_main(sizeof(args)/sizeof(char*)-1, args));
}

START_TEST(arg_packetwait_good)
{
        char* args[] = {
                "arping",
                "-W", "1.2",
                "-h", // To exit cleanly.
                "dummy",
                NULL
        };
        arping_exit(arping_main(sizeof(args)/sizeof(char*)-1, args));
}

START_TEST(timestamp_wrapping)
{
        struct timespec ts;
        memset(&ts, 0, sizeof(ts));
        ts.tv_sec = 1286800;
        ts.tv_nsec = 792762672;
        uint8_t first[WRAPPED_TIMESTAMP_SIZE];
        uint8_t second[WRAPPED_TIMESTAMP_SIZE];

        init_timestamp_key();
        wrap_timestamp(&ts, first);
        fail_unless(memcmp(first, &ts, sizeof(ts)));

        struct timespec out;
        fail_unless(unwrap_timestamp(first, &out));
        fail_unless(out.tv_sec == ts.tv_sec);
        fail_unless(out.tv_nsec == ts.tv_nsec);

        // Every session has its own key.
        init_timestamp_key();
        wrap_timestamp(&ts, second);
        fail_unless(memcmp(first, second, sizeof(first)));
} END_TEST

START_TEST(libnet_init_bad_nolo)
{
        // It'll only try lo if named interface fails.
        // So by accepting lo, we make sure it doesn't try lo.
        mock_libnet_lo_ok = 1;
        do_libnet_init("bad", 0);
} END_TEST

START_TEST(libnet_init_null_nolo_nonull)
{
        mock_libnet_lo_ok = 0;
        mock_libnet_null_ok = 0;
        do_libnet_init(NULL, 0);
} END_TEST

START_TEST(libnet_init_good)
{
        mock_libnet_lo_ok = 0; // Don't even try falling back to lo.
        do_libnet_init("good", 0);
        fail_if(libnet == NULL);
} END_TEST

START_TEST(libnet_init_null_nolo)
{
        mock_libnet_lo_ok = 0;
        mock_libnet_null_ok = 1;
        do_libnet_init(NULL, 0);
        fail_if(libnet == NULL);
}
END_TEST

#if USE_SECCOMP && defined(SYS_getrandom)
START_TEST(seccomp_getrandom)
{
        // Keep the test runner outside the sandbox. Use the syscall directly
        // so a libc vDSO implementation cannot hide a missing allowlist entry.
        const pid_t pid = fork();
        fail_if(pid < 0);
        if (pid == 0) {
                uint16_t id;
                drop_seccomp(STDOUT_FILENO, STDOUT_FILENO, -1);
                const long n = syscall(SYS_getrandom, &id, sizeof(id), 0);
                _exit(n == sizeof(id) ? 0 : 1);
        }
        int status;
        fail_unless(waitpid(pid, &status, 0) == pid);
        fail_unless(WIFEXITED(status));
        ck_assert_int_eq(WEXITSTATUS(status), 0);
}
END_TEST
#endif

#if USE_SECCOMP
START_TEST(seccomp_allocations)
{
        const pid_t pid = fork();
        fail_if(pid < 0);
        if (pid == 0) {
                drop_seccomp(STDOUT_FILENO, STDOUT_FILENO, -1);
                // A large allocation exercises mmap and munmap even with a
                // warm allocator inherited from the test runner.
                const size_t size = 16 * 1024 * 1024;
                volatile uint8_t *memory = malloc(size);
                if (!memory) {
                        _exit(1);
                }
                memory[0] = 1;
                memory[size - 1] = 2;
                free((void*)memory);
                _exit(0);
        }
        int status;
        fail_unless(waitpid(pid, &status, 0) == pid);
        fail_unless(WIFEXITED(status));
        ck_assert_int_eq(WEXITSTATUS(status), 0);
}
END_TEST

// Expect that the sandbox kills the process for doing `what`.
#define SECCOMP_MUST_KILL(what) do { \
        const pid_t pid = fork(); \
        fail_if(pid < 0); \
        if (pid == 0) { \
                what; \
                _exit(0); \
        } \
        int status; \
        fail_unless(waitpid(pid, &status, 0) == pid); \
        fail_unless(WIFSIGNALED(status)); \
        ck_assert_int_eq(WTERMSIG(status), SIGSYS); \
} while (0)

#if !defined(__s390__)
START_TEST(seccomp_no_executable_memory)
{
        SECCOMP_MUST_KILL({
                drop_seccomp(STDOUT_FILENO, STDOUT_FILENO, -1);
                mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        });
}
END_TEST

START_TEST(seccomp_no_file_mmap)
{
        FILE* f = tmpfile();
        fail_if(f == NULL);
        const int fd = fileno(f);
        fail_if(fd < 0);
        fail_unless(write(fd, "secret", 6) == 6);
        SECCOMP_MUST_KILL({
                drop_seccomp(STDOUT_FILENO, STDOUT_FILENO, -1);
                mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
        });
        SECCOMP_MUST_KILL({
                drop_seccomp(STDOUT_FILENO, STDOUT_FILENO, -1);
                mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        });
        SECCOMP_MUST_KILL({
                drop_seccomp(STDOUT_FILENO, STDOUT_FILENO, -1);
                mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        });
        fclose(f);
}
END_TEST
#endif

START_TEST(seccomp_ioctl_requests)
{
        const int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        fail_if(fd < 0);
        int pending;
        SECCOMP_MUST_KILL({
                drop_seccomp(fd, STDOUT_FILENO, -1);
                ioctl(fd, FIONREAD, &pending);
        });
        SECCOMP_MUST_KILL({
                drop_seccomp(STDOUT_FILENO, fd, -1);
                ioctl(fd, FIONREAD, &pending);
        });
        close(fd);
}
END_TEST

START_TEST(seccomp_read_fds)
{
        int allowed[2];
        int other[2];
        char ch;
        fail_if(socketpair(AF_UNIX, SOCK_DGRAM, 0, allowed));
        fail_if(socketpair(AF_UNIX, SOCK_DGRAM, 0, other));
        fail_unless(write(allowed[1], "abc", 1) == 1);
        fail_unless(write(allowed[1], "abc", 1) == 1);
        fail_unless(write(other[1], "abc", 1) == 1);

        const pid_t child = fork();
        fail_if(child < 0);
        if (child == 0) {
                // The capture socket.
                drop_seccomp(STDOUT_FILENO, allowed[0], -1);
                if (read(allowed[0], &ch, 1) != 1) {
                        _exit(1);
                }
                if (recvfrom(allowed[0], &ch, 1, 0, NULL, NULL) != 1) {
                        _exit(2);
                }
                _exit(0);
        }
        int child_status;
        fail_unless(waitpid(child, &child_status, 0) == child);
        fail_unless(WIFEXITED(child_status));
        ck_assert_int_eq(WEXITSTATUS(child_status), 0);

        // The random device.
        fail_unless(write(allowed[1], "abc", 1) == 1);
        const pid_t child2 = fork();
        fail_if(child2 < 0);
        if (child2 == 0) {
                drop_seccomp(STDOUT_FILENO, STDOUT_FILENO, allowed[0]);
                _exit(read(allowed[0], &ch, 1) == 1 ? 0 : 1);
        }
        fail_unless(waitpid(child2, &child_status, 0) == child2);
        fail_unless(WIFEXITED(child_status));
        ck_assert_int_eq(WEXITSTATUS(child_status), 0);

        SECCOMP_MUST_KILL({
                drop_seccomp(STDOUT_FILENO, allowed[0], -1);
                (void)!read(other[0], &ch, 1);
        });
        SECCOMP_MUST_KILL({
                drop_seccomp(STDOUT_FILENO, allowed[0], -1);
                recvfrom(other[0], &ch, 1, 0, NULL, NULL);
        });
        close(allowed[0]);
        close(allowed[1]);
        close(other[0]);
        close(other[1]);
}
END_TEST

START_TEST(seccomp_pcap_wait)
{
        // Any socket will do as a stand-in for the capture socket: the
        // calls only have to get past the filter.
        const int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        fail_if(fd < 0);
        const pid_t pid = fork();
        fail_if(pid < 0);
        if (pid == 0) {
                struct pollfd pfd = { .fd = fd, .events = POLLIN };
                struct sockaddr_storage addr;
                socklen_t addrlen = sizeof(addr);
                int err;
                socklen_t errlen = sizeof(err);
                struct ifreq ifr;
                memset(&ifr, 0, sizeof(ifr));
                strcpy(ifr.ifr_name, "lo");
                drop_seccomp(STDOUT_FILENO, fd, -1);
                // Use libc's poll(), like libpcap does, since which syscall
                // that ends up as depends on the architecture.
                if (poll(&pfd, 1, 0)) {
                        _exit(1);
                }
                // What libpcap does when poll() reports an error.
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen)) {
                        _exit(2);
                }
                if (getsockname(fd, (struct sockaddr*)&addr, &addrlen)) {
                        _exit(3);
                }
                if (ioctl(fd, SIOCGIFFLAGS, &ifr)) {
                        _exit(4);
                }
                _exit(0);
        }
        close(fd);
        int status;
        fail_unless(waitpid(pid, &status, 0) == pid);
        fail_unless(WIFEXITED(status));
        ck_assert_int_eq(WEXITSTATUS(status), 0);
}
END_TEST
#endif

START_TEST(cast_longlong_ulong_success)
{
        fail_unless(cast_longlong_ulong(0, NULL) == 0);
        fail_unless(cast_longlong_ulong(1, NULL) == 1);
#if ULONG_MAX < LLONG_MAX
        const long long largest = ULONG_MAX;
        const unsigned long expected = ULONG_MAX;
#else
        const long long largest = LLONG_MAX;
        const unsigned long expected = LLONG_MAX;
#endif
        fail_unless(cast_longlong_ulong(largest, NULL) == expected);
}
END_TEST

START_TEST(cast_longlong_ulong_negative)
{
        (void)cast_longlong_ulong(-1, NULL);
}
END_TEST

#if ULONG_MAX < LLONG_MAX
START_TEST(cast_longlong_ulong_overflow)
{
        const long long largest = ULONG_MAX;
        (void)cast_longlong_ulong(largest + 1, NULL);
}
END_TEST
#endif

START_TEST(bpf_filter_packets)
{
        const struct {
                int16_t tag;
                int buggy;
        } filters[] = {{-1, 0}, {7, 0}, {7, 1}};
        const struct {
                int16_t tag;
                uint8_t priority;
        } frames[] = {{-1, 0}, {7, 0}, {7, 1}, {7, 7}, {8, 1}};
        const char* protocols[] = {"arp", "icmp"};
        pcap_t* pcap = pcap_open_dead(DLT_EN10MB, 100);
        fail_if(pcap == NULL);
        for (size_t p = 0; p < 2; p++) {
                for (size_t f = 0; f < sizeof(filters)/sizeof(filters[0]); f++) {
                        char filter[64];
                        struct bpf_program bp;
                        arping_format_bpf_filter(filter, sizeof(filter), protocols[p],
                                                 filters[f].tag, filters[f].buggy);
                        fail_unless(pcap_compile(pcap, &bp, filter, 0, 0xffffffff) == 0);
                        for (size_t n = 0; n < sizeof(frames)/sizeof(frames[0]); n++) {
                                uint8_t packet[80] = {0};
                                size_t type_offset = 12;
                                if (frames[n].tag >= 0) {
                                        packet[12] = 0x81;
                                        const uint16_t tci = htons((uint16_t)(
                                                (frames[n].priority << 13) | frames[n].tag));
                                        memcpy(packet + 14, &tci, sizeof(tci));
                                        type_offset = 16;
                                }
                                packet[type_offset] = 0x08;
                                packet[type_offset + 1] = p == 0 ? 0x06 : 0x00;
                                if (p == 1) {
                                        packet[type_offset + 2] = 0x45;
                                        packet[type_offset + 11] = IPPROTO_ICMP;
                                }
                                struct pcap_pkthdr h = {.caplen = sizeof(packet),
                                                        .len = sizeof(packet)};
                                const int expected = filters[f].tag < 0
                                        ? frames[n].tag < 0
                                        : frames[n].tag >= 0 && (filters[f].buggy
                                                || frames[n].tag == filters[f].tag);
                                ck_assert_int_eq(pcap_offline_filter(&bp, &h, packet) != 0,
                                                 expected);
                                // A different EtherType must not pass either filter.
                                packet[type_offset] = 0x86;
                                packet[type_offset + 1] = 0xdd;
                                ck_assert_int_eq(pcap_offline_filter(&bp, &h, packet), 0);
                        }
                        pcap_freecode(&bp);
                }
        }
        pcap_close(pcap);
}
END_TEST

static Suite*
arping_suite(void)
{
        Suite* s = suite_create("Arping");


        TCase *tc_core;

        // libcheck broke test registries, so have to resort to code duplication. :-(
        // https://github.com/libcheck/check/pull/158/files
#define SIGH_LIBCHECK(tn) \
        tc_core = tcase_create(#tn);   \
        tcase_add_test(tc_core, tn); \
        suite_add_tcase(s, tc_core);

        SIGH_LIBCHECK(libnet_init_null_nolo);
        SIGH_LIBCHECK(test_mkpacket);
        SIGH_LIBCHECK(pingip_uninteresting_packet);
        SIGH_LIBCHECK(pingip_interesting_packet);
        SIGH_LIBCHECK(strip_newline_test);
        SIGH_LIBCHECK(get_mac_addr_success);
        SIGH_LIBCHECK(get_mac_addr_fail);
        SIGH_LIBCHECK(is_mac_addr_test);
        SIGH_LIBCHECK(libnet_init_good);
        SIGH_LIBCHECK(arg_maxcount_good);
        SIGH_LIBCHECK(arg_maxcount_hex);
        SIGH_LIBCHECK(arg_packetwait_good);
        SIGH_LIBCHECK(bpf_filter_packets);
        SIGH_LIBCHECK(timestamp_wrapping);
        SIGH_LIBCHECK(cast_longlong_ulong_success);
#if USE_SECCOMP && defined(SYS_getrandom)
        SIGH_LIBCHECK(seccomp_getrandom);
#endif
#if USE_SECCOMP
        SIGH_LIBCHECK(seccomp_allocations);
#if !defined(__s390__)
        SIGH_LIBCHECK(seccomp_no_executable_memory);
        SIGH_LIBCHECK(seccomp_no_file_mmap);
#endif
        SIGH_LIBCHECK(seccomp_ioctl_requests);
        SIGH_LIBCHECK(seccomp_read_fds);
        SIGH_LIBCHECK(seccomp_pcap_wait);
#endif

#define SIGH_LIBCHECK_EXIT(tn)          \
        tc_core = tcase_create(#tn);   \
        tcase_add_exit_test(tc_core, tn, 1);      \
        suite_add_tcase(s, tc_core);

        SIGH_LIBCHECK_EXIT(badarg_maxcount_neg);
        SIGH_LIBCHECK_EXIT(badarg_maxcount_nan);
        SIGH_LIBCHECK_EXIT(badarg_maxcount_range);
        SIGH_LIBCHECK_EXIT(badarg_packetwait_neg);
        SIGH_LIBCHECK_EXIT(badarg_packetwait_nan);
        SIGH_LIBCHECK_EXIT(badarg_packetwait_range);
        SIGH_LIBCHECK_EXIT(libnet_init_bad_nolo);
        SIGH_LIBCHECK_EXIT(libnet_init_null_nolo_nonull);
        SIGH_LIBCHECK_EXIT(cast_longlong_ulong_negative);
#if ULONG_MAX < LLONG_MAX
        SIGH_LIBCHECK_EXIT(cast_longlong_ulong_overflow);
#endif

        return s;
}

int
main()
{
        Suite *s = arping_suite();
        SRunner *sr = srunner_create(s);
        srunner_run_all(sr, CK_NORMAL);
        const int number_failed = srunner_ntests_failed(sr);
        srunner_free(sr);
        fprintf(stderr, "Number of failed tests: %d\n", number_failed);
        return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
/* ---- Emacs Variables ----
 * Local Variables:
 * c-basic-offset: 8
 * indent-tabs-mode: nil
 * End:
 */
