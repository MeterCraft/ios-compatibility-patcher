/*
 * libIOSCompat.dylib - optional runtime compatibility layer for IPA files
 * patched by iospatcher.
 *
 * The dylib is injected with LC_LOAD_DYLIB into the main app executable (and
 * optionally extensions / app clips).  At load time it reads
 * IOSCompatConfig.plist from the main bundle and then:
 *
 *   UIDevice            -systemVersion, -model, -localizedModel, -name
 *   NSProcessInfo       -operatingSystemVersion, -operatingSystemVersionString,
 *                       -isOperatingSystemAtLeastVersion:
 *   sysctlbyname()/sysctl()/sysctlnametomib()   device model, machine, product,
 *                       OS product version, optional build and kernel release
 *   uname()             machine (and release when a kernel version is set)
 *
 * Everything else is passed through to the kernel using the same sysctl
 * queries libSystem uses.
 * See docs/runtime-hooks.md for the full list of what is and is not
 * intercepted.  This file uses only the public Objective-C runtime C API and
 * libSystem, so it cross-compiles without the Apple SDK.
 */

#include "compat_logic.h"

/* The dylib is cross-compiled on Linux without the Apple SDK, so only the
 * minimal libSystem / Objective-C runtime declarations it needs are given
 * here.  Signatures match Darwin's public headers and ABI. */
#ifndef NULL
#define NULL ((void *)0)
#endif

extern int snprintf(char *str, size_t size, const char *format, ...);
extern void *memcpy(void *dst, const void *src, size_t n);
extern void *memset(void *dst, int c, size_t n);
extern size_t strlen(const char *s);
extern int strcmp(const char *a, const char *b);
extern int strncmp(const char *a, const char *b, size_t n);
extern int dprintf(int fd, const char *format, ...);

/* We deliberately do not call dlsym() to find the original sysctl/uname
 * implementations: dyld applies __DATA,__interpose to dlsym() results too,
 * so dlsym(RTLD_DEFAULT, "uname") returns our own replacement and recurses.
 * Instead the wrappers below issue the XNU sysctl syscall directly (same
 * mechanism libSystem's sysctl()/uname() use) and replicate libSystem's
 * user-space handling where needed. */

/* errno on Darwin is (*__error()). */
extern int *__error(void);
#define IC_ERRNO (*__error())
#define EPERM 1
#define ENOENT 2
#define ENOMEM 12
#define EFAULT 14
#define EINVAL 22
#define ENOSYS 78

#define IC_SYS_NAMELEN 256
struct utsname {
    char sysname[IC_SYS_NAMELEN];
    char nodename[IC_SYS_NAMELEN];
    char release[IC_SYS_NAMELEN];
    char version[IC_SYS_NAMELEN];
    char machine[IC_SYS_NAMELEN];
};

/* ------------------------------------------------------------------------ */
/* Objective-C runtime declarations (avoid pulling in Apple headers)        */
/* ------------------------------------------------------------------------ */

typedef void *ic_id;
typedef void *ic_sel;
typedef void *ic_class;
typedef void *ic_method;
typedef void *ic_imp;

extern ic_id objc_getClass(const char *name);
extern ic_sel sel_registerName(const char *name);
extern void objc_msgSend(void);
extern ic_method class_getInstanceMethod(ic_class cls, ic_sel name);
extern ic_imp method_setImplementation(ic_method method, ic_imp imp);

/* libSystem functions we interpose (prototypes match <sys/sysctl.h>). */
extern int sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen);
extern int sysctlnametomib(const char *name, int *mibp, size_t *sizep);
extern int sysctl(int *name, unsigned int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen);
extern int uname(struct utsname *buf);

/* ------------------------------------------------------------------------ */
/* State                                                                    */
/* ------------------------------------------------------------------------ */

static ic_config_t g_cfg;
static int g_ready = 0;

/* NSOperatingSystemVersion layout on 64-bit iOS: three NSInteger (long). */
typedef struct {
    long major;
    long minor;
    long patch;
} ic_os_version_t;

/* ------------------------------------------------------------------------ */
/* Logging                                                                  */
/* ------------------------------------------------------------------------ */

static void ic_log(const char *message) {
    if (g_cfg.logging) {
        dprintf(2, "[IOSCompat] %s\n", message);
    }
}

/* ------------------------------------------------------------------------ */
/* Configuration loading via NSBundle / NSDictionary                        */
/* ------------------------------------------------------------------------ */

static ic_id ic_msg_send_0(ic_id obj, const char *selname) {
    return ((ic_id (*)(ic_id, ic_sel))objc_msgSend)(obj, sel_registerName(selname));
}

static ic_id ic_nsstring_create(const char *text) {
    ic_class nsstring = (ic_class)objc_getClass("NSString");
    if (nsstring == NULL || text == NULL) {
        return NULL;
    }
    return ((ic_id (*)(ic_id, ic_sel, const char *))objc_msgSend)(
        nsstring, sel_registerName("stringWithUTF8String:"), text);
}

static int ic_is_kind_of(ic_id obj, ic_class cls) {
    if (obj == NULL || cls == NULL) {
        return 0;
    }
    return ((signed char (*)(ic_id, ic_sel, ic_id))objc_msgSend)(
               obj, sel_registerName("isKindOfClass:"), (ic_id)cls) != 0;
}

static ic_id ic_dict_object(ic_id dict, const char *key) {
    ic_id key_obj = ic_nsstring_create(key);
    if (key_obj == NULL) {
        return NULL;
    }
    return ((ic_id (*)(ic_id, ic_sel, ic_id))objc_msgSend)(
        dict, sel_registerName("objectForKey:"), key_obj);
}

static int ic_read_bool(ic_id dict, const char *key, ic_class nsnumber, int fallback) {
    ic_id value = ic_dict_object(dict, key);
    if (value == NULL || !ic_is_kind_of(value, nsnumber)) {
        return fallback;
    }
    return ((signed char (*)(ic_id, ic_sel))objc_msgSend)(value, sel_registerName("boolValue")) != 0;
}

static void ic_read_string(ic_id dict, const char *key, ic_class nsstring, char *dst, size_t dst_size) {
    if (dst == NULL || dst_size == 0) {
        return;
    }
    dst[0] = '\0';
    ic_id value = ic_dict_object(dict, key);
    if (value == NULL || !ic_is_kind_of(value, nsstring)) {
        return;
    }
    const char *utf8 = ((const char *(*)(ic_id, ic_sel))objc_msgSend)(value, sel_registerName("UTF8String"));
    if (utf8 != NULL) {
        ic_strlcpy(dst, dst_size, utf8);
    }
}

static void ic_load_config(void) {
    memset(&g_cfg, 0, sizeof(g_cfg));
    g_ready = 0;

    ic_class nsbundle = (ic_class)objc_getClass("NSBundle");
    ic_class nsdict = (ic_class)objc_getClass("NSDictionary");
    ic_class nsstring = (ic_class)objc_getClass("NSString");
    ic_class nsnumber = (ic_class)objc_getClass("NSNumber");
    if (nsbundle == NULL || nsdict == NULL || nsstring == NULL || nsnumber == NULL) {
        return; /* Foundation not available: stay a no-op. */
    }
    ic_id bundle = ic_msg_send_0((ic_id)nsbundle, "mainBundle");
    if (bundle == NULL) {
        return;
    }
    ic_id resource = ic_nsstring_create("IOSCompatConfig");
    ic_id type = ic_nsstring_create("plist");
    if (resource == NULL || type == NULL) {
        return;
    }
    ic_id path = ((ic_id (*)(ic_id, ic_sel, ic_id, ic_id))objc_msgSend)(
        bundle, sel_registerName("pathForResource:ofType:"), resource, type);
    if (path == NULL) {
        return; /* No configuration in this bundle: stay a no-op. */
    }
    ic_id dict = ((ic_id (*)(ic_id, ic_sel, ic_id))objc_msgSend)(
        (ic_id)nsdict, sel_registerName("dictionaryWithContentsOfFile:"), path);
    if (dict == NULL) {
        return;
    }

    g_cfg.enabled = ic_read_bool(dict, "Enabled", nsnumber, 1);
    g_cfg.spoof_device = ic_read_bool(dict, "SpoofDeviceInformation", nsnumber, 0);
    g_cfg.spoof_system = ic_read_bool(dict, "SpoofSystemVersion", nsnumber, 0);
    g_cfg.logging = ic_read_bool(dict, "Logging", nsnumber, 0);
    ic_read_string(dict, "DeviceModel", nsstring, g_cfg.device_model, sizeof(g_cfg.device_model));
    ic_read_string(dict, "DeviceMachine", nsstring, g_cfg.device_machine, sizeof(g_cfg.device_machine));
    ic_read_string(dict, "DeviceName", nsstring, g_cfg.device_name, sizeof(g_cfg.device_name));
    ic_read_string(dict, "IOSVersion", nsstring, g_cfg.ios_version, sizeof(g_cfg.ios_version));
    ic_read_string(dict, "IOSBuild", nsstring, g_cfg.ios_build, sizeof(g_cfg.ios_build));
    ic_read_string(dict, "IOSKernelVersion", nsstring, g_cfg.ios_kernel, sizeof(g_cfg.ios_kernel));

    g_ready = ic_config_finalize(&g_cfg);
    if (g_ready) {
        ic_log("configuration loaded; compatibility layer active");
    } else if (g_cfg.logging) {
        ic_log("configuration is disabled or invalid; compatibility layer inactive");
    }
}

/* ------------------------------------------------------------------------ */
/* Objective-C method hooks                                                 */
/* ------------------------------------------------------------------------ */

static void ic_hook_method(ic_class cls, const char *selname, void *replacement) {
    if (cls == NULL) {
        return;
    }
    ic_method method = class_getInstanceMethod(cls, sel_registerName(selname));
    if (method == NULL) {
        return;
    }
    method_setImplementation(method, (ic_imp)replacement);
}

/* UIDevice */

static ic_id ic_uid_device_system_version(ic_id self, ic_sel _cmd) {
    (void)self;
    (void)_cmd;
    char out[IC_MAX_VERSION];
    ic_format_version_short(g_cfg.version, out, sizeof(out));
    return ic_nsstring_create(out);
}

static const char *ic_device_family(void) {
    if (g_cfg.spoof_device && strncmp(g_cfg.device_model, "iPad", 4) == 0) {
        return "iPad";
    }
    if (g_cfg.spoof_device && strncmp(g_cfg.device_model, "iPod", 4) == 0) {
        return "iPod";
    }
    return "iPhone";
}

static ic_id ic_uid_device_model(ic_id self, ic_sel _cmd) {
    (void)self;
    (void)_cmd;
    return ic_nsstring_create(ic_device_family());
}

static ic_id ic_uid_device_localized_model(ic_id self, ic_sel _cmd) {
    (void)self;
    (void)_cmd;
    return ic_nsstring_create(ic_device_family());
}

static ic_id ic_uid_device_name(ic_id self, ic_sel _cmd) {
    (void)self;
    (void)_cmd;
    return ic_nsstring_create(g_cfg.device_name);
}

/* NSProcessInfo */

static ic_os_version_t ic_proc_os_version(ic_id self, ic_sel _cmd) {
    (void)self;
    (void)_cmd;
    ic_os_version_t v;
    v.major = g_cfg.version[0];
    v.minor = g_cfg.version[1];
    v.patch = g_cfg.version[2];
    return v;
}

static ic_id ic_proc_os_version_string(ic_id self, ic_sel _cmd) {
    (void)self;
    (void)_cmd;
    char out[IC_MAX_VERSION + IC_MAX_BUILD + 24];
    ic_format_os_version_string(g_cfg.version, g_cfg.ios_build, out, sizeof(out));
    return ic_nsstring_create(out);
}

static signed char ic_proc_is_at_least(ic_id self, ic_sel _cmd, ic_os_version_t minimum) {
    (void)self;
    (void)_cmd;
    int min_parts[3];
    if (minimum.major < 0 || minimum.minor < 0 || minimum.patch < 0) {
        return 0;
    }
    min_parts[0] = (int)minimum.major;
    min_parts[1] = (int)minimum.minor;
    min_parts[2] = (int)minimum.patch;
    return ic_version_at_least(g_cfg.version, min_parts) ? 1 : 0;
}

static void ic_install_objc_hooks(void) {
    ic_class uid_device = (ic_class)objc_getClass("UIDevice");
    if (g_cfg.spoof_device) {
        if (uid_device != NULL) {
            ic_hook_method(uid_device, "model", (void *)ic_uid_device_model);
            ic_hook_method(uid_device, "localizedModel", (void *)ic_uid_device_localized_model);
            ic_hook_method(uid_device, "name", (void *)ic_uid_device_name);
        } else {
            ic_log("UIDevice class not found; UIDevice model hooks not installed");
        }
    }
    if (g_cfg.spoof_system) {
        if (uid_device != NULL) {
            ic_hook_method(uid_device, "systemVersion", (void *)ic_uid_device_system_version);
        } else {
            ic_log("UIDevice class not found; UIDevice systemVersion hook not installed");
        }
        ic_class process_info = (ic_class)objc_getClass("NSProcessInfo");
        if (process_info != NULL) {
            ic_hook_method(process_info, "operatingSystemVersion", (void *)ic_proc_os_version);
            ic_hook_method(process_info, "operatingSystemVersionString", (void *)ic_proc_os_version_string);
            ic_hook_method(process_info, "isOperatingSystemAtLeastVersion:", (void *)ic_proc_is_at_least);
        } else {
            ic_log("NSProcessInfo class not found; NSProcessInfo hooks not installed");
        }
    }
}

/* ------------------------------------------------------------------------ */
/* sysctl / sysctlbyname / sysctlnametomib / uname interposition            */
/* ------------------------------------------------------------------------ */

static const char *ic_field_value(enum ic_field field) {
    switch (field) {
        case IC_FIELD_DEVICE_MODEL:
            return g_cfg.spoof_device ? g_cfg.device_model : NULL;
        case IC_FIELD_DEVICE_MACHINE:
            return g_cfg.spoof_device ? g_cfg.device_machine : NULL;
        case IC_FIELD_OS_VERSION:
            return g_cfg.spoof_system ? g_cfg.ios_version : NULL;
        case IC_FIELD_OS_BUILD:
            return (g_cfg.spoof_system && g_cfg.ios_build[0] != '\0') ? g_cfg.ios_build : NULL;
        case IC_FIELD_KERNEL_RELEASE:
            return (g_cfg.spoof_system && g_cfg.ios_kernel[0] != '\0') ? g_cfg.ios_kernel : NULL;
        default:
            return NULL;
    }
}

static int ic_field_is_spoofed(enum ic_field field) {
    return field != IC_FIELD_NONE && ic_field_value(field) != NULL;
}

/* ------------------------------------------------------------------------ */
/* Raw XNU syscall bridge                                                    */
/* ------------------------------------------------------------------------ */

#define IC_SYS_sysctl 202
#define IC_CTL_MAXNAME 12

/* Darwin arm64 ABI: syscall number in x16, arguments in x0-x5, svc #0x80.
 * On error the kernel returns the errno value in x0 and sets the carry flag
 * (C = 1); libSystem's syscall stubs then set errno and return -1. */
static long ic_raw_syscall6(long number, long arg0, long arg1, long arg2, long arg3, long arg4,
                            long arg5) {
#if defined(__aarch64__)
    register long x0 __asm__("x0") = arg0;
    register long x1 __asm__("x1") = arg1;
    register long x2 __asm__("x2") = arg2;
    register long x3 __asm__("x3") = arg3;
    register long x4 __asm__("x4") = arg4;
    register long x5 __asm__("x5") = arg5;
    register long x16 __asm__("x16") = number;
    register long err __asm__("x17");
    __asm__ volatile("svc #0x80\n\t"
                     "cset x17, cs"
                     : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x16),
                       "=r"(err)
                     :
                     : "memory", "cc");
    if (err != 0) {
        IC_ERRNO = (int)x0;
        return -1;
    }
    return x0;
#else
    (void)number;
    (void)arg0;
    (void)arg1;
    (void)arg2;
    (void)arg3;
    (void)arg4;
    (void)arg5;
    IC_ERRNO = ENOSYS;
    return -1;
#endif
}

static int ic_sysctl_kernel(int *name, unsigned int namelen, void *oldp, size_t *oldlenp,
                            void *newp, size_t newlen) {
    return (int)ic_raw_syscall6(IC_SYS_sysctl, (long)name, (long)namelen, (long)oldp,
                                (long)oldlenp, (long)newp, (long)newlen);
}

/* libSystem's sysctl() handles CTL_USER and KERN_EXEC entirely in user space
 * and forwards everything else to the kernel syscall.  Replicate that here
 * without depending on the interposed libSystem entry point. */
#define IC_CTL_KERN 1
#define IC_CTL_USER 8
#define IC_KERN_EXEC 45
#define IC_USER_CS_PATH 1
#define IC_PATH_STDPATH "/usr/bin:/bin:/usr/sbin:/sbin"

static int ic_sysctl_user(int *name, unsigned int namelen, void *oldp, size_t *oldlenp,
                          void *newp, size_t newlen) {
    (void)newlen;
    if (newp != NULL) {
        IC_ERRNO = EPERM;
        return -1;
    }
    if (namelen != 2 || name == NULL) {
        IC_ERRNO = EINVAL;
        return -1;
    }
    if (name[1] == IC_USER_CS_PATH) {
        size_t path_size = sizeof(IC_PATH_STDPATH); /* includes the NUL */
        if (oldlenp == NULL) {
            IC_ERRNO = EFAULT;
            return -1;
        }
        if (oldp != NULL && *oldlenp < path_size) {
            IC_ERRNO = ENOMEM;
            return -1;
        }
        *oldlenp = path_size;
        if (oldp != NULL) {
            memcpy(oldp, IC_PATH_STDPATH, path_size);
        }
        return 0;
    }
    if (oldlenp == NULL) {
        IC_ERRNO = EFAULT;
        return -1;
    }
    if (oldp != NULL && *oldlenp < sizeof(int)) {
        IC_ERRNO = ENOMEM;
        return -1;
    }
    *oldlenp = sizeof(int);
    if (oldp == NULL) {
        return 0;
    }
    int value;
    switch (name[1]) {
        case 2: value = 99; break;    /* USER_BC_BASE_MAX */
        case 3: value = 2048; break;  /* USER_BC_DIM_MAX */
        case 4: value = 99; break;    /* USER_BC_SCALE_MAX */
        case 5: value = 1000; break;  /* USER_BC_STRING_MAX */
        case 6: value = 2; break;     /* USER_COLL_WEIGHTS_MAX */
        case 7: value = 32; break;    /* USER_EXPR_NEST_MAX */
        case 8: value = 2048; break;  /* USER_LINE_MAX */
        case 9: value = 255; break;   /* USER_RE_DUP_MAX */
        case 10: value = 200112; break; /* USER_POSIX2_VERSION */
        case 11: value = 1; break;    /* USER_POSIX2_C_BIND */
        case 12: value = 1; break;    /* USER_POSIX2_C_DEV */
        case 13: value = 1; break;    /* USER_POSIX2_CHAR_TERM */
        case 14: value = 0; break;    /* USER_POSIX2_FORT_DEV */
        case 15: value = 1; break;    /* USER_POSIX2_FORT_RUN */
        case 16: value = 1; break;    /* USER_POSIX2_LOCALEDEF */
        case 17: value = 1; break;    /* USER_POSIX2_SW_DEV */
        case 18: value = 1; break;    /* USER_POSIX2_UPE */
        case 19: value = 20; break;   /* USER_STREAM_MAX (FOPEN_MAX) */
        case 20: value = 255; break;  /* USER_TZNAME_MAX (NAME_MAX) */
        default:
            IC_ERRNO = EINVAL;
            return -1;
    }
    memcpy(oldp, &value, sizeof(value));
    return 0;
}

static int ic_emit_spoofed_field(enum ic_field field, const char *label, void *oldp, size_t *oldlenp,
                                 void *newp, size_t newlen) {
    const char *value = ic_field_value(field);
    if (value == NULL) {
        return 1; /* not active: caller should pass through */
    }
    if (newp != NULL || newlen != 0) {
        IC_ERRNO = EPERM;
        return -1;
    }
    int rc = ic_sysctl_string_out(value, oldp, oldlenp);
    if (rc != IC_ERR_NONE) {
        IC_ERRNO = rc;
        return -1;
    }
    if (g_cfg.logging) {
        dprintf(2, "[IOSCompat] %s -> %s\n", label, value);
    }
    return 0;
}

static int ic_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (g_ready && name != NULL) {
        enum ic_field field = ic_field_from_name(name);
        if (ic_field_is_spoofed(field)) {
            return ic_emit_spoofed_field(field, name, oldp, oldlenp, newp, newlen);
        }
    }
    /* Same two-step name-to-OID lookup libSystem's sysctlbyname() performs. */
    if (name == NULL) {
        IC_ERRNO = EFAULT;
        return -1;
    }
    int name2oid_oid[2] = {0, 3};
    int real_oid[IC_CTL_MAXNAME + 2];
    size_t oidlen = sizeof(real_oid);
    if (ic_sysctl_kernel(name2oid_oid, 2, real_oid, &oidlen, (void *)name, strlen(name)) < 0) {
        return -1;
    }
    oidlen /= sizeof(int);
    if (oidlen == 0 || oidlen > IC_CTL_MAXNAME + 2) {
        IC_ERRNO = EINVAL;
        return -1;
    }
    return ic_sysctl_kernel(real_oid, (unsigned int)oidlen, oldp, oldlenp, newp, newlen);
}

static int ic_sysctl(int *name, unsigned int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (name == NULL) {
        IC_ERRNO = EFAULT;
        return -1;
    }
    if (g_ready) {
        enum ic_field field = ic_field_from_mib(name, namelen);
        if (ic_field_is_spoofed(field)) {
            return ic_emit_spoofed_field(field, "sysctl(mib)", oldp, oldlenp, newp, newlen);
        }
    }
    if (name[0] == IC_CTL_USER) {
        return ic_sysctl_user(name, namelen, oldp, oldlenp, newp, newlen);
    }
    if (namelen == 2 && name[0] == IC_CTL_KERN && name[1] == IC_KERN_EXEC) {
        if (newp != NULL) {
            IC_ERRNO = EPERM;
            return -1;
        }
        if (oldp == NULL) {
            if (oldlenp != NULL) {
                *oldlenp = 2;
            }
            return 0;
        }
        if (oldlenp == NULL) {
            IC_ERRNO = EFAULT;
            return -1;
        }
        if (*oldlenp < 2) {
            IC_ERRNO = ENOMEM;
            return -1;
        }
        memcpy(oldp, "/", 2);
        *oldlenp = 2;
        return 0;
    }
    return ic_sysctl_kernel(name, namelen, oldp, oldlenp, newp, newlen);
}

static int ic_sysctlnametomib(const char *name, int *mibp, size_t *sizep) {
    if (g_ready && name != NULL) {
        enum ic_field field = ic_field_from_name(name);
        if (ic_field_is_spoofed(field)) {
            if (mibp == NULL || sizep == NULL) {
                IC_ERRNO = EFAULT;
                return -1;
            }
            if (*sizep < 2) {
                IC_ERRNO = ENOMEM;
                return -1;
            }
            int mib[2] = {0, 0};
            unsigned int length = 2;
            if (!ic_mib_for_field(field, mib, &length)) {
                IC_ERRNO = EINVAL;
                return -1;
            }
            mibp[0] = mib[0];
            mibp[1] = mib[1];
            *sizep = 2;
            return 0;
        }
    }
    if (name == NULL || sizep == NULL) {
        IC_ERRNO = EFAULT;
        return -1;
    }
    int oid[2] = {0, 3};
    if (*sizep > ((size_t)-1) / sizeof(int)) {
        IC_ERRNO = EINVAL;
        return -1;
    }
    *sizep *= sizeof(int);
    int rc = ic_sysctl_kernel(oid, 2, mibp, sizep, (void *)name, strlen(name));
    *sizep /= sizeof(int);
    return rc;
}

static int ic_uname(struct utsname *buf) {
    if (buf == NULL) {
        IC_ERRNO = EFAULT;
        return -1;
    }
    /* Mirror libSystem's uname(): five sysctl queries, newline/tab cleanup in
     * version, then the device/system spoof is layered on top. */
    int mib[2];
    size_t len;
    char *p;
    int rval = 0;

    mib[0] = 1; /* CTL_KERN */
    mib[1] = 1; /* KERN_OSTYPE */
    len = sizeof(buf->sysname);
    if (ic_sysctl_kernel(mib, 2, buf->sysname, &len, NULL, 0) == -1) {
        rval = -1;
    }

    mib[0] = 1;  /* CTL_KERN */
    mib[1] = 10; /* KERN_HOSTNAME */
    len = sizeof(buf->nodename);
    if (ic_sysctl_kernel(mib, 2, buf->nodename, &len, NULL, 0) == -1) {
        rval = -1;
    }

    mib[0] = 1; /* CTL_KERN */
    mib[1] = 2; /* KERN_OSRELEASE */
    len = sizeof(buf->release);
    if (ic_sysctl_kernel(mib, 2, buf->release, &len, NULL, 0) == -1) {
        rval = -1;
    }

    mib[0] = 1; /* CTL_KERN */
    mib[1] = 4; /* KERN_VERSION */
    len = sizeof(buf->version);
    if (ic_sysctl_kernel(mib, 2, buf->version, &len, NULL, 0) == -1) {
        rval = -1;
    } else {
        if (len > sizeof(buf->version)) {
            len = sizeof(buf->version);
        }
        for (p = buf->version; len--; ++p) {
            if (*p == '\n' || *p == '\t') {
                if (len > 1) {
                    *p = ' ';
                } else {
                    *p = '\0';
                }
            }
        }
    }

    mib[0] = 6; /* CTL_HW */
    mib[1] = 1; /* HW_MACHINE */
    len = sizeof(buf->machine);
    if (ic_sysctl_kernel(mib, 2, buf->machine, &len, NULL, 0) == -1) {
        rval = -1;
    }

    if (rval == 0 && g_ready) {
        ic_uname_apply(buf->release, buf->machine, sizeof(buf->machine),
                       g_cfg.spoof_device, g_cfg.spoof_system,
                       g_cfg.device_model, g_cfg.ios_kernel);
    }
    return rval;
}

/* dyld interposition table: { replacement, replacee }. */
typedef struct {
    const void *replacement;
    const void *replacee;
} ic_interpose_t;

__attribute__((used, section("__DATA,__interpose"))) static const ic_interpose_t ic_interpose_entries[] = {
    {(const void *)&ic_sysctlbyname, (const void *)&sysctlbyname},
    {(const void *)&ic_sysctlnametomib, (const void *)&sysctlnametomib},
    {(const void *)&ic_sysctl, (const void *)&sysctl},
    {(const void *)&ic_uname, (const void *)&uname},
};

/* ------------------------------------------------------------------------ */
/* Constructor                                                              */
/* ------------------------------------------------------------------------ */

__attribute__((constructor)) static void ic_initialize(void) {
    ic_class pool_class = (ic_class)objc_getClass("NSAutoreleasePool");
    ic_id pool = NULL;
    if (pool_class != NULL) {
        pool = ic_msg_send_0((ic_id)pool_class, "new");
    }
    ic_load_config();
    if (g_ready) {
        ic_install_objc_hooks();
    }
    if (pool != NULL) {
        ((void (*)(ic_id, ic_sel))objc_msgSend)(pool, sel_registerName("drain"));
    }
}
