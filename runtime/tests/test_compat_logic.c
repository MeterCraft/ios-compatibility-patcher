/* Host unit tests for runtime/src/compat_logic.c.
 * Build and run:
 *   cc -Wall -Wextra -Werror -I runtime/src runtime/tests/test_compat_logic.c \
 *      runtime/src/compat_logic.c -o /tmp/test_compat_logic && /tmp/test_compat_logic
 */
#include "compat_logic.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;
static int checks = 0;

#define CHECK(cond) do { \
    checks++; \
    if (!(cond)) { \
        failures++; \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

static void test_parse_version(void) {
    int v[3] = {0, 0, 0};
    CHECK(ic_parse_version("17", v) == 1 && v[0] == 17 && v[1] == 0 && v[2] == 0);
    CHECK(ic_parse_version("17.0", v) == 1 && v[0] == 17 && v[1] == 0 && v[2] == 0);
    CHECK(ic_parse_version("16.6.1", v) == 1 && v[0] == 16 && v[1] == 6 && v[2] == 1);
    CHECK(ic_parse_version("12.5.7", v) == 1 && v[0] == 12 && v[1] == 5 && v[2] == 7);
    CHECK(ic_parse_version("", v) == 0);
    CHECK(ic_parse_version(NULL, v) == 0);
    CHECK(ic_parse_version("17.", v) == 0);
    CHECK(ic_parse_version(".17", v) == 0);
    CHECK(ic_parse_version("17.0.0.1", v) == 0);
    CHECK(ic_parse_version("17.0 beta", v) == 0);
    CHECK(ic_parse_version("17.0b1", v) == 0);
    CHECK(ic_parse_version("-1.0", v) == 0);
    CHECK(ic_parse_version("12345.0", v) == 0);
    CHECK(ic_parse_version("17..1", v) == 0);
}

static void test_formatting(void) {
    char buf[64];
    int v[3] = {17, 0, 0};
    CHECK(ic_format_version_short(v, buf, sizeof(buf)) == 4);
    CHECK(strcmp(buf, "17.0") == 0);
    int v2[3] = {16, 6, 1};
    CHECK(ic_format_version_short(v2, buf, sizeof(buf)) == 6);
    CHECK(strcmp(buf, "16.6.1") == 0);
    /* truncation is safe and NUL-terminated */
    CHECK(ic_format_version_short(v2, buf, 4) == 3);
    CHECK(strcmp(buf, "16.") == 0);

    CHECK(ic_format_os_version_string(v2, "20G75", buf, sizeof(buf)) == strlen("Version 16.6.1 (Build 20G75)"));
    CHECK(strcmp(buf, "Version 16.6.1 (Build 20G75)") == 0);
    CHECK(ic_format_os_version_string(v, "", buf, sizeof(buf)) == strlen("Version 17.0"));
    CHECK(strcmp(buf, "Version 17.0") == 0);
    CHECK(ic_format_os_version_string(v, NULL, buf, sizeof(buf)) == strlen("Version 17.0"));
    CHECK(strcmp(buf, "Version 17.0") == 0);

    CHECK(ic_strlcpy(buf, sizeof(buf), "iPhone15,2") == 10);
    CHECK(strcmp(buf, "iPhone15,2") == 0);
    CHECK(ic_strlcpy(buf, 5, "iPhone15,2") == 10);
    CHECK(strcmp(buf, "iPho") == 0);
    CHECK(ic_strlcpy(NULL, 0, "abc") == 3);
}

static void test_validation(void) {
    char buf[128];
    CHECK(ic_validate_build("21A329") == 1);
    CHECK(ic_validate_build("20G75") == 1);
    CHECK(ic_validate_build("19H12a") == 1);
    CHECK(ic_validate_build("21A3290") == 1);
    CHECK(ic_validate_build("") == 0);
    CHECK(ic_validate_build("A329") == 0);
    CHECK(ic_validate_build("21a329") == 0);
    CHECK(ic_validate_build("21A") == 0);
    CHECK(ic_validate_build("21A329ab") == 0);
    CHECK(ic_validate_build("123A329") == 0);
    CHECK(ic_validate_build("21A123456") == 0);
    CHECK(ic_validate_build("21A329 ") == 0);

    CHECK(ic_validate_kernel("23.0.0") == 1);
    CHECK(ic_validate_kernel("22.6.0") == 1);
    CHECK(ic_validate_kernel("23.0") == 0);
    CHECK(ic_validate_kernel("23.0.0.1") == 0);
    CHECK(ic_validate_kernel("abc") == 0);
    CHECK(ic_validate_kernel("") == 0);

    ic_strlcpy(buf, sizeof(buf), "iPhone 14 Pro");
    CHECK(ic_is_printable_nonempty(buf, sizeof(buf)) == 1);
    CHECK(ic_is_printable_nonempty("", 16) == 0);
    CHECK(ic_is_printable_nonempty("bad\tname", 16) == 0);
    CHECK(ic_is_printable_nonempty("0123456789", 10) == 0); /* no room for NUL */
    CHECK(ic_is_printable_nonempty("012345678", 10) == 1);

    int v17[3] = {17, 0, 0};
    int v16[3] = {16, 6, 1};
    int v16_0[3] = {16, 0, 0};
    int v17_0_1[3] = {17, 0, 1};
    CHECK(ic_version_at_least(v17, v17) == 1);
    CHECK(ic_version_at_least(v17, v16) == 1);
    CHECK(ic_version_at_least(v16, v17) == 0);
    CHECK(ic_version_at_least(v16, v16_0) == 1);
    CHECK(ic_version_at_least(v17, v17_0_1) == 0);
}

static void test_config_finalize(void) {
    ic_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    CHECK(ic_config_finalize(&cfg) == 0); /* disabled */

    cfg.enabled = 1;
    CHECK(ic_config_finalize(&cfg) == 0); /* no spoof flags */

    cfg.spoof_device = 1;
    cfg.spoof_system = 1;
    CHECK(ic_config_finalize(&cfg) == 0); /* missing values */

    ic_strlcpy(cfg.device_model, sizeof(cfg.device_model), "iPhone15,2");
    ic_strlcpy(cfg.device_machine, sizeof(cfg.device_machine), "D73AP");
    ic_strlcpy(cfg.device_name, sizeof(cfg.device_name), "iPhone 14 Pro");
    ic_strlcpy(cfg.ios_version, sizeof(cfg.ios_version), "17.0");
    CHECK(ic_config_finalize(&cfg) == 1);
    CHECK(cfg.version[0] == 17 && cfg.version[1] == 0 && cfg.version[2] == 0);

    ic_strlcpy(cfg.ios_build, sizeof(cfg.ios_build), "21A329");
    CHECK(ic_config_finalize(&cfg) == 1);
    ic_strlcpy(cfg.ios_build, sizeof(cfg.ios_build), "garbage");
    CHECK(ic_config_finalize(&cfg) == 0);
    ic_strlcpy(cfg.ios_build, sizeof(cfg.ios_build), "");
    CHECK(ic_config_finalize(&cfg) == 1);

    ic_strlcpy(cfg.ios_kernel, sizeof(cfg.ios_kernel), "23.0.0");
    CHECK(ic_config_finalize(&cfg) == 1);
    ic_strlcpy(cfg.ios_kernel, sizeof(cfg.ios_kernel), "23.0");
    CHECK(ic_config_finalize(&cfg) == 0);
    ic_strlcpy(cfg.ios_kernel, sizeof(cfg.ios_kernel), "");

    ic_strlcpy(cfg.ios_version, sizeof(cfg.ios_version), "17.x");
    CHECK(ic_config_finalize(&cfg) == 0);
    ic_strlcpy(cfg.ios_version, sizeof(cfg.ios_version), "17.0");

    /* device-only spoofing is valid without an iOS version */
    cfg.spoof_system = 0;
    ic_strlcpy(cfg.ios_version, sizeof(cfg.ios_version), "");
    CHECK(ic_config_finalize(&cfg) == 1);
    cfg.spoof_system = 1;
    cfg.spoof_device = 0;
    ic_strlcpy(cfg.ios_version, sizeof(cfg.ios_version), "16.6.1");
    memset(cfg.device_model, 0, sizeof(cfg.device_model));
    CHECK(ic_config_finalize(&cfg) == 1);
}

static void test_mapping(void) {
    CHECK(ic_field_from_name("hw.machine") == IC_FIELD_DEVICE_MODEL);
    CHECK(ic_field_from_name("hw.product") == IC_FIELD_DEVICE_MODEL);
    CHECK(ic_field_from_name("hw.model") == IC_FIELD_DEVICE_MACHINE);
    CHECK(ic_field_from_name("hw.target") == IC_FIELD_DEVICE_MACHINE);
    CHECK(ic_field_from_name("kern.osproductversion") == IC_FIELD_OS_VERSION);
    CHECK(ic_field_from_name("kern.osversion") == IC_FIELD_OS_BUILD);
    CHECK(ic_field_from_name("kern.osrelease") == IC_FIELD_KERNEL_RELEASE);
    CHECK(ic_field_from_name("hw.ncpu") == IC_FIELD_NONE);
    CHECK(ic_field_from_name("kern.hostname") == IC_FIELD_NONE);
    CHECK(ic_field_from_name("hw.machinex") == IC_FIELD_NONE);
    CHECK(ic_field_from_name(NULL) == IC_FIELD_NONE);

    int mib[4];
    int hw_machine[2] = {6, 1};
    int hw_model[2] = {6, 2};
    int hw_target[2] = {6, 26};
    int hw_product[2] = {6, 27};
    int kern_osrelease[2] = {1, 2};
    int kern_osversion[2] = {1, 65};
    int other[2] = {6, 12};
    int too_short[1] = {6};
    CHECK(ic_field_from_mib(hw_machine, 2) == IC_FIELD_DEVICE_MODEL);
    CHECK(ic_field_from_mib(hw_product, 2) == IC_FIELD_DEVICE_MODEL);
    CHECK(ic_field_from_mib(hw_model, 2) == IC_FIELD_DEVICE_MACHINE);
    CHECK(ic_field_from_mib(hw_target, 2) == IC_FIELD_DEVICE_MACHINE);
    CHECK(ic_field_from_mib(kern_osrelease, 2) == IC_FIELD_KERNEL_RELEASE);
    CHECK(ic_field_from_mib(kern_osversion, 2) == IC_FIELD_OS_BUILD);
    CHECK(ic_field_from_mib(other, 2) == IC_FIELD_NONE);
    CHECK(ic_field_from_mib(too_short, 1) == IC_FIELD_NONE);
    CHECK(ic_field_from_mib(NULL, 2) == IC_FIELD_NONE);

    unsigned int len = 4;
    CHECK(ic_mib_for_field(IC_FIELD_OS_VERSION, mib, &len) == 1);
    CHECK(len == 2 && mib[0] == IC_CTL_SENTINEL && mib[1] == IC_FIELD_OS_VERSION);
    CHECK(ic_field_from_mib(mib, len) == IC_FIELD_OS_VERSION);
    len = 1;
    CHECK(ic_mib_for_field(IC_FIELD_OS_VERSION, mib, &len) == 0);
    len = 4;
    CHECK(ic_mib_for_field(IC_FIELD_NONE, mib, &len) == 0);
    CHECK(ic_mib_for_field((enum ic_field)99, mib, &len) == 0);
}

static void test_sysctl_string_out(void) {
    size_t len = 0;
    /* query required size */
    CHECK(ic_sysctl_string_out("iPhone15,2", NULL, &len) == 0);
    CHECK(len == 11);
    /* exact fit includes the NUL */
    char buf[32];
    memset(buf, 'X', sizeof(buf));
    len = 11;
    CHECK(ic_sysctl_string_out("iPhone15,2", buf, &len) == 0);
    CHECK(len == 11 && strcmp(buf, "iPhone15,2") == 0 && buf[11] == 'X');
    /* larger buffer: only len+1 bytes written, rest untouched, size updated */
    memset(buf, 'X', sizeof(buf));
    len = sizeof(buf);
    CHECK(ic_sysctl_string_out("17.0", buf, &len) == 0);
    CHECK(len == 5 && strcmp(buf, "17.0") == 0 && buf[5] == 'X');
    /* too small: ENOMEM, buffer untouched, cursor reset to 0 */
    memset(buf, 'X', sizeof(buf));
    len = 4;
    CHECK(ic_sysctl_string_out("iPhone15,2", buf, &len) == IC_ERR_ENOMEM);
    CHECK(len == 0 && buf[0] == 'X');
    len = 0;
    CHECK(ic_sysctl_string_out("17.0", buf, &len) == IC_ERR_ENOMEM && len == 0);
    /* NULL oldlenp is EFAULT */
    CHECK(ic_sysctl_string_out("17.0", buf, NULL) == IC_ERR_EFAULT);
}

static void test_uname_apply(void) {
    char release[256];
    char machine[256];
    ic_strlcpy(release, sizeof(release), "22.6.0");
    ic_strlcpy(machine, sizeof(machine), "iPhone14,5");
    CHECK(ic_uname_apply(release, machine, sizeof(machine), 1, 0, "iPhone15,2", "") == 1);
    CHECK(strcmp(machine, "iPhone15,2") == 0);
    CHECK(strcmp(release, "22.6.0") == 0);
    CHECK(ic_uname_apply(release, machine, sizeof(machine), 0, 1, "iPhone15,2", "23.0.0") == 1);
    CHECK(strcmp(release, "23.0.0") == 0);
    CHECK(strcmp(machine, "iPhone15,2") == 0);
    /* empty kernel leaves release untouched */
    ic_strlcpy(release, sizeof(release), "22.6.0");
    ic_strlcpy(machine, sizeof(machine), "iPhone14,5");
    CHECK(ic_uname_apply(release, machine, sizeof(machine), 1, 1, "iPhone15,2", "") == 1);
    CHECK(strcmp(release, "22.6.0") == 0);
    CHECK(strcmp(machine, "iPhone15,2") == 0);
    /* flags off -> unchanged */
    ic_strlcpy(machine, sizeof(machine), "iPhone14,5");
    CHECK(ic_uname_apply(release, machine, sizeof(machine), 0, 0, "iPhone15,2", "23.0.0") == 0);
    CHECK(strcmp(machine, "iPhone14,5") == 0);
    /* small field is truncated safely */
    char tiny[6];
    CHECK(ic_uname_apply(tiny, tiny, sizeof(tiny), 1, 0, "iPhone15,2", "") == 1);
    CHECK(strcmp(tiny, "iPhon") == 0);
}

int main(void) {
    test_parse_version();
    test_formatting();
    test_validation();
    test_config_finalize();
    test_mapping();
    test_sysctl_string_out();
    test_uname_apply();
    printf("%d checks, %d failure(s)\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
