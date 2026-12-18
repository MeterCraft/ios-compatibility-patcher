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
 * Everything else is passed through to the original libSystem functions.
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

/* dlfcn.h: special handles accepted by dlsym() on Darwin. */
extern void *dlsym(void *handle, const char *symbol);
#define IC_RTLD_DEFAULT ((void *)-2)
#define IC_RTLD_NEXT ((void *)-1)

/* errno on Darwin is (*__error()). */
extern int *__error(void);
#define IC_ERRNO (*__error())
#define EPERM 1
#define EFAULT 14
#define ENOMEM 12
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

static int (*real_sysctlbyname)(const char *, void *, size_t *, void *, size_t);
static int (*real_sysctlnametomib)(const char *, int *, size_t *);
static int (*real_sysctl)(int *, unsigned int, void *, size_t *, void *, size_t);
static int (*real_uname)(struct utsname *);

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

/* Resolve the original libSystem functions.  Our replacement functions have
 * distinct names (ic_*), so RTLD_DEFAULT lookups of the original symbol names
 * always find libSystem's implementation and never ourselves. */
static void *ic_find_real(const char *symbol) {
    void *ptr = dlsym(IC_RTLD_DEFAULT, symbol);
    if (ptr == NULL) {
        ptr = dlsym(IC_RTLD_NEXT, symbol);
    }
    return ptr;
}

static void ic_resolve_real(void) {
    if (real_sysctlbyname == NULL) {
        real_sysctlbyname = (int (*)(const char *, void *, size_t *, void *, size_t))
            ic_find_real("sysctlbyname");
    }
    if (real_sysctl == NULL) {
        real_sysctl = (int (*)(int *, unsigned int, void *, size_t *, void *, size_t))
            ic_find_real("sysctl");
    }
    if (real_sysctlnametomib == NULL) {
        real_sysctlnametomib = (int (*)(const char *, int *, size_t *))
            ic_find_real("sysctlnametomib");
    }
    if (real_uname == NULL) {
        real_uname = (int (*)(struct utsname *))ic_find_real("uname");
    }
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
    ic_resolve_real();
    if (real_sysctlbyname == NULL) {
        IC_ERRNO = ENOSYS;
        return -1;
    }
    return real_sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

static int ic_sysctl(int *name, unsigned int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (g_ready && name != NULL) {
        enum ic_field field = ic_field_from_mib(name, namelen);
        if (ic_field_is_spoofed(field)) {
            return ic_emit_spoofed_field(field, "sysctl(mib)", oldp, oldlenp, newp, newlen);
        }
    }
    ic_resolve_real();
    if (real_sysctl == NULL) {
        IC_ERRNO = ENOSYS;
        return -1;
    }
    return real_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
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
    ic_resolve_real();
    if (real_sysctlnametomib == NULL) {
        IC_ERRNO = ENOSYS;
        return -1;
    }
    return real_sysctlnametomib(name, mibp, sizep);
}

static int ic_uname(struct utsname *buf) {
    ic_resolve_real();
    if (real_uname == NULL) {
        IC_ERRNO = ENOSYS;
        return -1;
    }
    int rc = real_uname(buf);
    if (rc != 0) {
        return rc;
    }
    if (g_ready && buf != NULL) {
        ic_uname_apply(buf->release, buf->machine, sizeof(buf->machine),
                       g_cfg.spoof_device, g_cfg.spoof_system,
                       g_cfg.device_model, g_cfg.ios_kernel);
    }
    return 0;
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
