#include<fcntl.h>
#include<unistd.h>
#include<libnet.h>
#include"config.h"

#define UNUSED(x) (void)(x)
int mock_libnet_null_ok = 1;
int mock_libnet_lo_ok = 1;

// The real libnet_getfd() is used on the mock context, and callers expect a
// valid descriptor from it.
static libnet_t*
mock_libnet_new(void)
{
        libnet_t* l = calloc(1, sizeof(libnet_t));
        if (l) {
                l->fd = open("/dev/null", O_RDWR);
        }
        return l;
}

void
libnet_destroy(libnet_t* l)
{
        if (l) {
                close(l->fd);
        }
        free(l);
}

#if HAVE_LIBNET_INIT_CONST
#define LIBNET_INIT_CONST const
#else
#define LIBNET_INIT_CONST
#endif

libnet_t*
libnet_init(int injection_type, LIBNET_INIT_CONST char *device, char *err_buf)
{
        UNUSED(injection_type);
        UNUSED(err_buf);
        if (device == NULL) {
                if (mock_libnet_null_ok) {
                        return mock_libnet_new();
                }
                return NULL;
        }
        if (!strcmp(device, "bad")) {
                return NULL;
        }
        if (!strcmp(device, "good")) {
                return mock_libnet_new();
        }
        if (mock_libnet_lo_ok && !strcmp(device, "lo")) {
                return mock_libnet_new();
        }
        return NULL;
}

/* ---- Emacs Variables ----
 * Local Variables:
 * c-basic-offset: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vim: ts=8 sw=8
 */
