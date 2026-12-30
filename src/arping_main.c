/* arping/src/arping_main.c
 *
 *  Copyright (C) 2015 Thomas Habets <thomas@habets.se>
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
#if HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>

#if HAVE_SYS_SYSCALL_H
#include <sys/syscall.h>
#endif

#include"arping.h"
#include "cast.h"

/**
 * Don't keep file descriptors that arping did not open itself.
 *
 * chroot() does not close anything. A directory inherited from whoever started
 * arping, which is an unprivileged user if arping is suid, would remain a way
 * out of the chroot: fchdir() and the *at() calls need no privilege.
 *
 * Must be called before anything opens a file descriptor.
 */
static void
drop_inherited_fds(void)
{
        // stdin, stdout and stderr have to stay, so they must not be
        // directories.
        for (int fd = 0; fd <= STDERR_FILENO; fd++) {
                struct stat st;
                if (!fstat(fd, &st) && S_ISDIR(st.st_mode)) {
                        fprintf(stderr,
                                "arping: file descriptor %d is a directory\n",
                                fd);
                        arping_exit(1);
                }
        }
#if HAVE_CLOSEFROM
        closefrom(STDERR_FILENO + 1);
#else
#ifdef SYS_close_range
        // Linux libc without closefrom(). Unlike the loop below this does not
        // depend on RLIMIT_NOFILE, which whoever started arping chose.
        if (!syscall(SYS_close_range, STDERR_FILENO + 1, ~0U, 0)) {
                return;
        }
#endif
        const int maxfd = cast_long_int(sysconf(_SC_OPEN_MAX), NULL);
        for (int fd = STDERR_FILENO + 1; fd < maxfd; fd++) {
                close(fd);
        }
#endif
}

/**
 * main() wrapping arping_main() for testing purposes.
 */
int
main(int argc, char **argv)
{
        drop_inherited_fds();
        arping_exit(arping_main(argc, argv));
}
/* ---- Emacs Variables ----
 * Local Variables:
 * c-basic-offset: 8
 * indent-tabs-mode: nil
 * End:
 */
