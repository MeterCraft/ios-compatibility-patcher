#include "compat_logic.h"

#ifdef IC_FREESTANDING
/* No SDK headers are used when cross-compiling the iOS dylib. */
extern int snprintf(char *str, size_t size, const char *format, ...);
extern void *memcpy(void *dst, const void *src, size_t n);
extern void *memset(void *dst, int c, size_t n);
extern size_t strlen(const char *s);
extern int strcmp(const char *a, const char *b);
#else
#include <stdio.h>
#include <string.h>
#endif

size_t ic_strlcpy(char *dst, size_t dst_size, const char *src) {
    size_t len = src ? strlen(src) : 0;
    if (dst == NULL || dst_size == 0) {
        return len;
    }
    size_t n = len < dst_size - 1 ? len : dst_size - 1;
    if (n > 0) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
    return len;
}

int ic_parse_version(const char *text, int out[3]) {
    if (text == NULL || out == NULL || *text == '\0') {
        return 0;
    }
    int comps[3] = {0, 0, 0};
    int count = 0;
    const char *p = text;
    while (1) {
        if (count >= 3) {
            return 0;
        }
        if (*p < '0' || *p > '9') {
            return 0;
        }
        long value = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            value = value * 10 + (*p - '0');
            digits++;
            if (digits > 4 || value > 9999) {
                return 0;
            }
            p++;
        }
        comps[count++] = (int)value;
        if (*p == '\0') {
            break;
        }
        if (*p != '.') {
            return 0;
        }
        p++;
        if (*p == '\0') {
            return 0; /* trailing dot */
        }
    }
    out[0] = comps[0];
    out[1] = comps[1];
    out[2] = comps[2];
    return 1;
}

size_t ic_format_version_short(const int version[3], char *out, size_t out_size) {
    if (out == NULL || out_size == 0) {
        return 0;
    }
    int n;
    if (version[2] != 0) {
        n = snprintf(out, out_size, "%d.%d.%d", version[0], version[1], version[2]);
    } else {
        n = snprintf(out, out_size, "%d.%d", version[0], version[1]);
    }
    if (n < 0) {
        out[0] = '\0';
        return 0;
    }
    return (size_t)n < out_size ? (size_t)n : out_size - 1;
}

size_t ic_format_os_version_string(const int version[3], const char *build, char *out, size_t out_size) {
    if (out == NULL || out_size == 0) {
        return 0;
    }
    char ver[24];
    ic_format_version_short(version, ver, sizeof(ver));
    int n;
    if (build != NULL && build[0] != '\0') {
        n = snprintf(out, out_size, "Version %s (Build %s)", ver, build);
    } else {
        n = snprintf(out, out_size, "Version %s", ver);
    }
    if (n < 0) {
        out[0] = '\0';
        return 0;
    }
    return (size_t)n < out_size ? (size_t)n : out_size - 1;
}

int ic_validate_build(const char *text) {
    if (text == NULL) {
        return 0;
    }
    int digits = 0;
    while (*text >= '0' && *text <= '9') {
        digits++;
        text++;
        if (digits > 2) {
            return 0;
        }
    }
    if (digits < 1) {
        return 0;
    }
    if (*text < 'A' || *text > 'Z') {
        return 0;
    }
    text++;
    int build_digits = 0;
    while (*text >= '0' && *text <= '9') {
        build_digits++;
        text++;
        if (build_digits > 5) {
            return 0;
        }
    }
    if (build_digits < 1) {
        return 0;
    }
    if (*text >= 'a' && *text <= 'z') {
        text++;
    }
    return *text == '\0';
}

int ic_validate_kernel(const char *text) {
    if (text == NULL) {
        return 0;
    }
    for (int part = 0; part < 3; part++) {
        int digits = 0;
        while (*text >= '0' && *text <= '9') {
            digits++;
            text++;
            if (digits > 5) {
                return 0;
            }
        }
        if (digits < 1) {
            return 0;
        }
        if (part < 2) {
            if (*text != '.') {
                return 0;
            }
            text++;
        }
    }
    return *text == '\0';
}

int ic_is_printable_nonempty(const char *text, size_t buffer_size) {
    if (text == NULL || buffer_size == 0) {
        return 0;
    }
    size_t len = strlen(text);
    if (len == 0 || len >= buffer_size) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)text[i];
        if (c < 0x20 || c == 0x7F) {
            return 0;
        }
    }
    return 1;
}

int ic_version_at_least(const int version[3], const int minimum[3]) {
    for (int i = 0; i < 3; i++) {
        if (version[i] != minimum[i]) {
            return version[i] > minimum[i];
        }
    }
    return 1;
}

int ic_config_finalize(ic_config_t *cfg) {
    if (cfg == NULL) {
        return 0;
    }
    if (!cfg->enabled) {
        return 0;
    }
    if (!cfg->spoof_device && !cfg->spoof_system) {
        return 0;
    }
    if (cfg->spoof_device) {
        if (!ic_is_printable_nonempty(cfg->device_model, sizeof(cfg->device_model))) {
            return 0;
        }
        if (!ic_is_printable_nonempty(cfg->device_machine, sizeof(cfg->device_machine))) {
            return 0;
        }
        if (!ic_is_printable_nonempty(cfg->device_name, sizeof(cfg->device_name))) {
            return 0;
        }
    }
    if (cfg->spoof_system) {
        if (!ic_parse_version(cfg->ios_version, cfg->version)) {
            return 0;
        }
        if (cfg->ios_build[0] != '\0' && !ic_validate_build(cfg->ios_build)) {
            return 0;
        }
        if (cfg->ios_kernel[0] != '\0' && !ic_validate_kernel(cfg->ios_kernel)) {
            return 0;
        }
    }
    return 1;
}

enum ic_field ic_field_from_name(const char *name) {
    if (name == NULL) {
        return IC_FIELD_NONE;
    }
    if (strcmp(name, "hw.machine") == 0 || strcmp(name, "hw.product") == 0) {
        return IC_FIELD_DEVICE_MODEL;
    }
    if (strcmp(name, "hw.model") == 0 || strcmp(name, "hw.target") == 0) {
        return IC_FIELD_DEVICE_MACHINE;
    }
    if (strcmp(name, "kern.osproductversion") == 0) {
        return IC_FIELD_OS_VERSION;
    }
    if (strcmp(name, "kern.osversion") == 0) {
        return IC_FIELD_OS_BUILD;
    }
    if (strcmp(name, "kern.osrelease") == 0) {
        return IC_FIELD_KERNEL_RELEASE;
    }
    return IC_FIELD_NONE;
}

enum ic_field ic_field_from_mib(const int *mib, unsigned int len) {
    if (mib == NULL || len < 2) {
        return IC_FIELD_NONE;
    }
    /* XNU <sys/sysctl.h>: CTL_KERN=1, KERN_OSRELEASE=2, KERN_OSVERSION=65,
     * CTL_HW=6, HW_MACHINE=1, HW_MODEL=2, HW_TARGET=26, HW_PRODUCT=27. */
    if (mib[0] == 6) {
        switch (mib[1]) {
            case 1:  /* HW_MACHINE */
            case 27: /* HW_PRODUCT */
                return IC_FIELD_DEVICE_MODEL;
            case 2:  /* HW_MODEL */
            case 26: /* HW_TARGET */
                return IC_FIELD_DEVICE_MACHINE;
            default:
                return IC_FIELD_NONE;
        }
    }
    if (mib[0] == 1) {
        switch (mib[1]) {
            case 65: /* KERN_OSVERSION */
                return IC_FIELD_OS_BUILD;
            case 2: /* KERN_OSRELEASE */
                return IC_FIELD_KERNEL_RELEASE;
            default:
                return IC_FIELD_NONE;
        }
    }
    if (mib[0] == IC_CTL_SENTINEL) {
        switch (mib[1]) {
            case IC_FIELD_DEVICE_MODEL:
            case IC_FIELD_DEVICE_MACHINE:
            case IC_FIELD_OS_VERSION:
            case IC_FIELD_OS_BUILD:
            case IC_FIELD_KERNEL_RELEASE:
                return (enum ic_field)mib[1];
            default:
                return IC_FIELD_NONE;
        }
    }
    return IC_FIELD_NONE;
}

int ic_mib_for_field(enum ic_field field, int *mib, unsigned int *len) {
    if (mib == NULL || len == NULL) {
        return 0;
    }
    if (field < IC_FIELD_DEVICE_MODEL || field > IC_FIELD_KERNEL_RELEASE) {
        return 0;
    }
    if (*len < 2) {
        return 0;
    }
    mib[0] = IC_CTL_SENTINEL;
    mib[1] = (int)field;
    *len = 2;
    return 1;
}

int ic_sysctl_string_out(const char *value, void *oldp, size_t *oldlenp) {
    if (oldlenp == NULL || value == NULL) {
        return IC_ERR_EFAULT;
    }
    size_t len = strlen(value);
    size_t required = len + 1;
    if (oldp == NULL) {
        *oldlenp = required;
        return IC_ERR_NONE;
    }
    if (*oldlenp < required) {
        /* XNU's sysctl_old_user returns ENOMEM before copying (and the
         * syscall then reports a zero output cursor in *oldlenp). */
        *oldlenp = 0;
        return IC_ERR_ENOMEM;
    }
    memcpy(oldp, value, required);
    *oldlenp = required;
    return IC_ERR_NONE;
}

int ic_uname_apply(char *release_field, char *machine_field, size_t field_size,
                   int spoof_device, int spoof_system, const char *model, const char *kernel) {
    int applied = 0;
    if (field_size == 0) {
        return 0;
    }
    if (spoof_system && kernel != NULL && kernel[0] != '\0' && release_field != NULL) {
        ic_strlcpy(release_field, field_size, kernel);
        applied++;
    }
    if (spoof_device && model != NULL && model[0] != '\0' && machine_field != NULL) {
        ic_strlcpy(machine_field, field_size, model);
        applied++;
    }
    return applied;
}
