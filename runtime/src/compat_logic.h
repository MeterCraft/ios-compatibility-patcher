/*
 * Pure logic for libIOSCompat, kept free of platform headers so it can be
 * unit-tested on the build host (Linux) with a normal C compiler.
 */
#ifndef IOSCOMPAT_COMPAT_LOGIC_H
#define IOSCOMPAT_COMPAT_LOGIC_H

#ifdef IC_FREESTANDING
/* Cross-compiling without Apple SDK headers: rely on compiler builtins and
 * declare the few libSystem functions we use ourselves. */
typedef __SIZE_TYPE__ size_t;
#ifndef NULL
#define NULL ((void *)0)
#endif
#else
#include <stddef.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define IC_MAX_DEVICE_MODEL 32
#define IC_MAX_DEVICE_MACHINE 32
#define IC_MAX_DEVICE_NAME 128
#define IC_MAX_VERSION 24
#define IC_MAX_BUILD 24
#define IC_MAX_KERNEL 24

/* Portable copies of the errno values used (Darwin and Linux agree). */
#define IC_ERR_NONE 0
#define IC_ERR_EPERM 1
#define IC_ERR_ENOENT 2
#define IC_ERR_ENOMEM 12
#define IC_ERR_EFAULT 14

/* Synthetic MIB first level used for names that are resolved via
 * sysctlnametomib and later passed to sysctl() by MIB. */
#define IC_CTL_SENTINEL 0x4943 /* 'IC' */

enum ic_field {
    IC_FIELD_NONE = 0,
    IC_FIELD_DEVICE_MODEL = 1,    /* hw.machine, hw.product, uname.machine */
    IC_FIELD_DEVICE_MACHINE = 2,  /* hw.model, hw.target */
    IC_FIELD_OS_VERSION = 3,      /* kern.osproductversion */
    IC_FIELD_OS_BUILD = 4,        /* kern.osversion (only if build configured) */
    IC_FIELD_KERNEL_RELEASE = 5   /* kern.osrelease, uname.release (only if configured) */
};

typedef struct {
    int enabled;       /* master switch (Enabled) */
    int spoof_device;  /* SpoofDeviceInformation */
    int spoof_system;  /* SpoofSystemVersion */
    int logging;       /* Logging */
    char device_model[IC_MAX_DEVICE_MODEL];
    char device_machine[IC_MAX_DEVICE_MACHINE];
    char device_name[IC_MAX_DEVICE_NAME];
    char ios_version[IC_MAX_VERSION];
    char ios_build[IC_MAX_BUILD];     /* optional, "" when unset */
    char ios_kernel[IC_MAX_KERNEL];   /* optional, "" when unset */
    int version[3];                   /* parsed ios_version */
} ic_config_t;

/* --- strings / versions ------------------------------------------------- */

size_t ic_strlcpy(char *dst, size_t dst_size, const char *src);
int ic_parse_version(const char *text, int out[3]);
size_t ic_format_version_short(const int version[3], char *out, size_t out_size);
size_t ic_format_os_version_string(const int version[3], const char *build, char *out, size_t out_size);
int ic_validate_build(const char *text);
int ic_validate_kernel(const char *text);
int ic_is_printable_nonempty(const char *text, size_t buffer_size);
int ic_version_at_least(const int version[3], const int minimum[3]);

/* Validate a loaded configuration. Returns 1 when usable, 0 otherwise. */
int ic_config_finalize(ic_config_t *cfg);

/* --- sysctl / MIB mapping ----------------------------------------------- */

enum ic_field ic_field_from_name(const char *name);
enum ic_field ic_field_from_mib(const int *mib, unsigned int len);
int ic_mib_for_field(enum ic_field field, int *mib, unsigned int *len);

/* Mimic XNU sysctl string output semantics.  oldp == NULL queries the
 * required size (including the terminating NUL).  A non-NULL buffer that is
 * too small returns IC_ERR_ENOMEM without writing to it (XNU sysctl_old_user
 * does not partially copy in that case).  Returns 0 or an IC_ERR_* code. */
int ic_sysctl_string_out(const char *value, void *oldp, size_t *oldlenp);

/* Apply spoofed values to the release/machine fields of a utsname-like
 * struct (each field is `field_size` bytes). Returns number of fields
 * actually overwritten. */
int ic_uname_apply(char *release_field, char *machine_field, size_t field_size,
                   int spoof_device, int spoof_system, const char *model, const char *kernel);

#ifdef __cplusplus
}
#endif

#endif /* IOSCOMPAT_COMPAT_LOGIC_H */
