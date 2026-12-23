/*
 * ios_auth_compat.m -- UniXNU standalone iOS/iPadOS Apple ID, iCloud & APNs
 * compatibility dylib (/usr/lib/libunixnu_ios_auth_compat.dylib).
 *
 * Adapted modularly from nx789j-hakios-ios26 (userland/inject_store26.m) for
 * stock non-jailbroken UniXNU iOS/iPadOS kernels (zero Substrate dependency):
 *   1. Non-SEP Keychain protection-class mapping (akpu / SecAccessControl -> cku)
 *      via Darwin DYLD_INTERPOSE on SecItemAdd / SecItemUpdate.
 *   2. Default-on loopback Anisette-v3 relay (unixnu-anisetted on 127.0.0.1:6969),
 *      GSA 4-tuple alignment (gsa.apple.com / gsas.apple.com / idmsa.apple.com),
 *      AIASSession Request.cpd alignment, and BAA VM/process exemption.
 *   3. Strict HTTPS *.icloud.com header alignment, AppleAccount Absinthe skip,
 *      and AADeviceProvisioningSession relay.
 *   4. cdpd non-SEP interactive CDP/Octagon UI prompt short-circuit (strictly cdpd).
 *   5. cloudd Personal Persona normalization, *.icloud.com C2 header alignment,
 *      and *.icloud-content.com HTTP/3 guard (strictly cloudd).
 *   6. apsd default-on BAA opt-out & standalone PKCS#12 client identity loader
 *      (PART 4F, strictly apsd) + akd APNs fast-nil / cmd=100 guard / token file.
 *
 * Enabled by default with zero pre-created files. Create
 * /private/var/db/unixnu-auth/disable_auth_compat to opt out completely, or
 * place a custom loopback URL (or "off") in /private/var/db/unixnu-auth/anisette_url.txt.
 */

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <dispatch/dispatch.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <netdb.h>
#include <netinet/in.h>
#include <os/log.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "anisetted/unixnu_anisette_util.h"

#define UNIXNU_AUTH_STATE_DIR            "/private/var/db/unixnu-auth"
#define UNIXNU_AUTH_DISABLE_PATH         "/private/var/db/unixnu-auth/disable_auth_compat"
#define UNIXNU_AUTH_ANISETTE_URL_PATH    "/private/var/db/unixnu-auth/anisette_url.txt"
#define UNIXNU_AUTH_DEFAULT_ANISETTE_URL "http://127.0.0.1:6969"
#define UNIXNU_AUTH_NAC_CONF_PATH        "/private/var/db/unixnu-auth/nac_signer.conf"
#define UNIXNU_AUTH_NAC_CONF_MAX_BYTES   1024u
#define UNIXNU_AUTH_NAC_CONF_TTL_MS      5000LL
#define UNIXNU_AUTH_NAC_NONCE_MIN_LEN    8u
#define UNIXNU_AUTH_NAC_NONCE_MAX_LEN    128u
#define UNIXNU_AUTH_NAC_MAX_BODY_BYTES   1048576u
#define UNIXNU_AUTH_NAC_MAX_SIG_BYTES    16384u
#define UNIXNU_AUTH_NAC_MAX_REPLY_BYTES  65536u
#define UNIXNU_AUTH_NAC_MAX_FRAME_BYTES  1500000u
#define UNIXNU_AUTH_CDPD_GUARD_PATH      "/private/var/db/unixnu-auth/cdpd_guard.txt"
#define UNIXNU_AUTH_APNS_TOKEN_PATH      "/private/var/db/unixnu-auth/apns_token.txt"
#define UNIXNU_AUTH_APNS_P12_PRIMARY     "/private/var/db/unixnu-auth/apns_identity.p12"
#define UNIXNU_AUTH_APNS_P12_FALLBACK    "/private/var/mobile/Library/ApplePushService/apns_identity.p12"
#define UNIXNU_AUTH_APNS_PASS_PRIMARY    "/private/var/db/unixnu-auth/apns_identity.pass"
#define UNIXNU_AUTH_APNS_PASS_FALLBACK   "/private/var/mobile/Library/ApplePushService/apns_identity.pass"
#define UNIXNU_AUTH_APNS_P12_MIN_BYTES   256u
#define UNIXNU_AUTH_APNS_P12_MAX_BYTES   (64u * 1024u)
#define UNIXNU_AUTH_APNS_PASS_MAX_BYTES  256u
#define UNIXNU_AUTH_APNS_TOKEN_MIN_HEX   64u
#define UNIXNU_AUTH_APNS_TOKEN_MAX_HEX   128u
#define UNIXNU_AUTH_RETRY_TTL_MS         5000LL
#define UNIXNU_AUTH_ANISETTE_TTL_MS      2000LL
#define UNIXNU_LEGACY_SYNTH_PERSONA      "11111111-1111-4111-8111-000000000501"
#define UNIXNU_PERSONAL_PERSONA_FALLBACK "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5"

#define DYLD_INTERPOSE(_replacement, _replacee)                                           \
    __attribute__((used)) static struct {                                                 \
        const void *replacement;                                                          \
        const void *replacee;                                                             \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = {           \
        (const void *)(uintptr_t)&_replacement,                                           \
        (const void *)(uintptr_t)&_replacee,                                              \
    }

static char g_proc[64] = "";
static bool g_disabled = false;
static bool g_is_akd = false;
static bool g_is_accountsd = false;
static bool g_is_apsd = false;
static bool g_is_cdpd = false;
static bool g_is_cloudd = false;
static bool g_is_icloud_auth_client = false;
static bool g_needs_kc_compat = false;
static bool g_verbose = false;

static int64_t
unixnu_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0LL;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static void
unixnu_log(const char *fmt, ...)
{
    if (!g_verbose) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

static void
unixnu_diag_log(const char *msg)
{
    if (msg != NULL && msg[0] != '\0') {
        os_log(OS_LOG_DEFAULT, "[unixnu-auth] %{public}s", msg);
    }
}

static NSString *
unixnu_sorted_keys_summary(id dictObj)
{
    if (![dictObj isKindOfClass:[NSDictionary class]]) {
        return @"-";
    }
    NSDictionary *dict = (NSDictionary *)dictObj;
    NSMutableArray<NSString *> *keys = [NSMutableArray arrayWithCapacity:dict.count];
    for (id k in dict) {
        if ([k isKindOfClass:[NSString class]]) {
            [keys addObject:(NSString *)k];
        }
    }
    [keys sortUsingSelector:@selector(compare:)];
    return keys.count > 0 ? [keys componentsJoinedByString:@","] : @"(empty)";
}

static void
unixnu_diag_loopback_state(int state, const char *detail)
{
    static int s_last_state = -1;
    if (state != s_last_state) {
        s_last_state = state;
        char buf[160];
        snprintf(buf, sizeof(buf), "loopback[%s] %s", g_proc, detail != NULL ? detail : "?");
        unixnu_diag_log(buf);
    }
}

static int
unixnu_open_retry(const char *path, int flags)
{
    int fd;
    do {
        fd = open(path, flags, 0);
    } while (fd < 0 && errno == EINTR);
    return fd;
}

static bool
unixnu_check_disable_sentinel(void)
{
    struct stat st;
    return lstat(UNIXNU_AUTH_DISABLE_PATH, &st) == 0;
}

static bool
unixnu_swizzle_method(const char *cls_name, const char *sel_name, bool is_class_method,
                      IMP replacement, IMP *orig_out)
{
    Class cls = objc_getClass(cls_name);
    if (cls == Nil) {
        return false;
    }
    SEL sel = sel_registerName(sel_name);
    Method m = is_class_method ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
    if (m == NULL) {
        return false;
    }
    IMP cur = method_getImplementation(m);
    if (cur == replacement) {
        return true;
    }
    IMP prev = method_setImplementation(m, replacement);
    if (orig_out != NULL) {
        __atomic_store_n(orig_out, prev, __ATOMIC_RELEASE);
    }
    return prev != NULL;
}

static void
unixnu_dict_set_ci(NSMutableDictionary *dict, NSString *key, id value)
{
    if (dict == nil || key == nil || value == nil) {
        return;
    }
    NSMutableArray *toRemove = nil;
    for (id existing in dict) {
        if ([existing isKindOfClass:[NSString class]] &&
            [(NSString *)existing caseInsensitiveCompare:key] == NSOrderedSame &&
            ![(NSString *)existing isEqualToString:key]) {
            if (toRemove == nil) {
                toRemove = [NSMutableArray arrayWithCapacity:2];
            }
            [toRemove addObject:existing];
        }
    }
    if (toRemove != nil) {
        [dict removeObjectsForKeys:toRemove];
    }
    dict[key] = value;
}

/* ============================================================================
 * Module 1: Non-SEP Keychain Protection-Class Mapping (akpu/SecAccessControl -> cku)
 * ============================================================================ */

static _Thread_local int t_in_sec_item = 0;

static CFDictionaryRef
unixnu_adjust_kc_dict(CFDictionaryRef dict)
{
    if (dict == NULL || CFGetTypeID(dict) != CFDictionaryGetTypeID()) {
        return NULL;
    }
    CFTypeRef ac = CFDictionaryGetValue(dict, kSecAttrAccessControl);
    CFTypeRef acc = CFDictionaryGetValue(dict, kSecAttrAccessible);
    if (ac != NULL) {
        CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(NULL, 0, dict);
        if (copy != NULL) {
            CFDictionaryRemoveValue(copy, kSecAttrAccessControl);
            CFDictionarySetValue(copy, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
        }
        return copy;
    }
    if (acc != NULL && CFGetTypeID(acc) == CFStringGetTypeID() &&
        CFEqual(acc, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly)) {
        CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(NULL, 0, dict);
        if (copy != NULL) {
            CFDictionarySetValue(copy, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
        }
        return copy;
    }
    return NULL;
}

static OSStatus
unixnu_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result)
{
    if (g_disabled || !g_needs_kc_compat || t_in_sec_item > 0) {
        return SecItemAdd(attributes, result);
    }
    t_in_sec_item++;
    CFDictionaryRef adj = unixnu_adjust_kc_dict(attributes);
    OSStatus st = SecItemAdd(adj != NULL ? adj : attributes, result);
    if (adj != NULL) {
        CFRelease(adj);
    }
    t_in_sec_item--;
    return st;
}

static OSStatus
unixnu_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attributesToUpdate)
{
    if (g_disabled || !g_needs_kc_compat || t_in_sec_item > 0) {
        return SecItemUpdate(query, attributesToUpdate);
    }
    t_in_sec_item++;
    CFDictionaryRef adj = unixnu_adjust_kc_dict(attributesToUpdate);
    OSStatus st = SecItemUpdate(query, adj != NULL ? adj : attributesToUpdate);
    if (adj != NULL) {
        CFRelease(adj);
    }
    t_in_sec_item--;
    return st;
}

DYLD_INTERPOSE(unixnu_SecItemAdd, SecItemAdd);
DYLD_INTERPOSE(unixnu_SecItemUpdate, SecItemUpdate);

/* ============================================================================
 * Module 2 & 3: Default-On Loopback Anisette-v3 Relay, GSA 4-tuple, BAA
 *               Exemption, Strict HTTPS *.icloud.com Header Alignment,
 *               AppleAccount Absinthe Skip & APNs Token Helper
 * ============================================================================ */

static pthread_mutex_t g_ani_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_ani_url_cached[256] = "";
static int64_t g_ani_url_checked_ms = 0LL;
static NSDictionary *g_ani_hdrs_cached = nil;
static int64_t g_ani_hdrs_cached_ms = 0LL;

static bool
unixnu_read_anisette_url(char *out, size_t cap)
{
    if (g_disabled) {
        return false;
    }
    int64_t now = unixnu_monotonic_ms();
    pthread_mutex_lock(&g_ani_mu);
    if (g_ani_url_checked_ms != 0LL && (now - g_ani_url_checked_ms) < UNIXNU_AUTH_RETRY_TTL_MS) {
        bool ok = (g_ani_url_cached[0] != '\0');
        if (ok && out != NULL && cap > 0u) {
            strlcpy(out, g_ani_url_cached, cap);
        }
        pthread_mutex_unlock(&g_ani_mu);
        return ok;
    }
    pthread_mutex_unlock(&g_ani_mu);

    char url_buf[256];
    url_buf[0] = '\0';

    if (!unixnu_check_disable_sentinel()) {
        int fd = unixnu_open_retry(UNIXNU_AUTH_ANISETTE_URL_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size < 512) {
                char raw[512];
                ssize_t n = read(fd, raw, sizeof(raw) - 1u);
                if (n > 0) {
                    raw[n] = '\0';
                    /* If file explicitly says "off", rw_anisette_sanitize_url returns false -> disabled. */
                    (void)rw_anisette_sanitize_url(raw, url_buf, sizeof(url_buf));
                }
            }
            close(fd);
        } else if (errno == ENOENT) {
            /* Default ON: loopback unixnu-anisetted on 127.0.0.1:6969 with zero pre-created files. */
            strlcpy(url_buf, UNIXNU_AUTH_DEFAULT_ANISETTE_URL, sizeof(url_buf));
        }
    }

    pthread_mutex_lock(&g_ani_mu);
    strlcpy(g_ani_url_cached, url_buf, sizeof(g_ani_url_cached));
    g_ani_url_checked_ms = now;
    bool ok = (g_ani_url_cached[0] != '\0');
    if (ok && out != NULL && cap > 0u) {
        strlcpy(out, g_ani_url_cached, cap);
    }
    pthread_mutex_unlock(&g_ani_mu);
    return ok;
}

static bool
unixnu_is_gsa_url(NSURL *url)
{
    if (url == nil) {
        return false;
    }
    NSString *scheme = url.scheme.lowercaseString;
    NSString *host = url.host.lowercaseString;
    if (![scheme isEqualToString:@"https"] || host == nil) {
        return false;
    }
    return [host isEqualToString:@"gsa.apple.com"] ||
           [host isEqualToString:@"gsas.apple.com"] ||
           [host isEqualToString:@"idmsa.apple.com"];
}

static bool
unixnu_is_icloud_https_url(NSURL *url)
{
    if (url == nil) {
        return false;
    }
    NSString *scheme = url.scheme.lowercaseString;
    NSString *host = url.host.lowercaseString;
    if (![scheme isEqualToString:@"https"] || host == nil) {
        return false;
    }
    return [host isEqualToString:@"icloud.com"] || [host hasSuffix:@".icloud.com"];
}

static bool
unixnu_is_icloud_content_url(NSURL *url)
{
    if (url == nil) {
        return false;
    }
    NSString *host = url.host.lowercaseString;
    if (host == nil) {
        return false;
    }
    return [host isEqualToString:@"icloud-content.com"] || [host hasSuffix:@".icloud-content.com"];
}

static NSDictionary *
unixnu_loopback_anisette_get(const char *override_path, bool ignore_cache)
{
    char url_str[256];
    if (!unixnu_read_anisette_url(url_str, sizeof(url_str))) {
        return nil;
    }
    int64_t now = unixnu_monotonic_ms();
    if (!ignore_cache && override_path == NULL) {
        pthread_mutex_lock(&g_ani_mu);
        if (g_ani_hdrs_cached != nil && (now - g_ani_hdrs_cached_ms) < UNIXNU_AUTH_ANISETTE_TTL_MS) {
            NSDictionary *copy = g_ani_hdrs_cached;
            pthread_mutex_unlock(&g_ani_mu);
            return copy;
        }
        pthread_mutex_unlock(&g_ani_mu);
    }

    char host[128], path[128];
    uint16_t port = 0;
    if (!rw_anisette_parse_http_endpoint(url_str, host, sizeof(host), &port, path, sizeof(path))) {
        return nil;
    }
    if (!rw_anisette_is_loopback_url(url_str)) {
        return nil;
    }
    const char *req_path = (override_path != NULL && override_path[0] == '/') ? override_path : path;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return nil;
    }
    struct timeval tv = { .tv_sec = 4, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        int e = errno;
        close(fd);
        char msg[80];
        snprintf(msg, sizeof(msg), "fail step=connect errno=%d", e);
        unixnu_diag_loopback_state(1, msg);
        return nil;
    }
    char req[384];
    int req_len = snprintf(req, sizeof(req),
                           "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                           req_path, (unsigned)port);
    if (req_len <= 0 || send(fd, req, (size_t)req_len, 0) != req_len) {
        close(fd);
        unixnu_diag_loopback_state(2, "fail step=send");
        return nil;
    }

    char resp[8192];
    size_t total = 0u;
    while (total + 1u < sizeof(resp)) {
        ssize_t r = recv(fd, resp + total, sizeof(resp) - 1u - total, 0);
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r <= 0) {
            break;
        }
        total += (size_t)r;
    }
    close(fd);
    resp[total] = '\0';

    char *body = strstr(resp, "\r\n\r\n");
    if (body == NULL) {
        unixnu_diag_loopback_state(3, "fail step=hdr_end");
        return nil;
    }
    body += 4;
    size_t body_len = total - (size_t)(body - resp);
    if (body_len < 2u) {
        unixnu_diag_loopback_state(4, "fail step=short_body");
        return nil;
    }

    NSData *jsonData = [NSData dataWithBytes:body length:body_len];
    id parsed = [NSJSONSerialization JSONObjectWithData:jsonData options:0 error:nil];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        unixnu_diag_loopback_state(5, "fail step=json");
        return nil;
    }
    NSDictionary *dict = (NSDictionary *)parsed;
    if (![dict[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]] ||
        ![dict[@"X-Apple-I-MD"] isKindOfClass:[NSString class]]) {
        unixnu_diag_loopback_state(6, "fail step=missing_md");
        return nil;
    }
    unixnu_diag_loopback_state(0, "ok");

    pthread_mutex_lock(&g_ani_mu);
    g_ani_hdrs_cached = [dict copy];
    g_ani_hdrs_cached_ms = now;
    pthread_mutex_unlock(&g_ani_mu);
    return g_ani_hdrs_cached;
}

static NSDictionary *
unixnu_fetch_anisette_headers(void)
{
    return unixnu_loopback_anisette_get(NULL, false);
}

static bool
unixnu_reprovision_anisette(void)
{
    NSDictionary *hdrs = unixnu_loopback_anisette_get("/reprovision", true);
    return hdrs != nil;
}

static id
unixnu_build_ak_anisette_data(NSDictionary *hdrs)
{
    if (hdrs == nil) {
        return nil;
    }
    Class cls = objc_getClass("AKAnisetteData");
    if (cls == Nil) {
        return nil;
    }
    id obj = ((id (*)(id, SEL))objc_msgSend)((id)cls, sel_registerName("alloc"));
    obj = ((id (*)(id, SEL))objc_msgSend)(obj, sel_registerName("init"));
    if (obj == nil) {
        return nil;
    }
    NSString *mid = hdrs[@"X-Apple-I-MD-M"];
    NSString *otp = hdrs[@"X-Apple-I-MD"];
    NSString *rinfoStr = [hdrs[@"X-Apple-I-MD-RINFO"] description];
    uint64_t rinfo = rw_anisette_parse_rinfo(rinfoStr.UTF8String);
    if ([obj respondsToSelector:sel_registerName("setMachineID:")]) {
        ((void (*)(id, SEL, id))objc_msgSend)(obj, sel_registerName("setMachineID:"), mid);
    }
    if ([obj respondsToSelector:sel_registerName("setOneTimePassword:")]) {
        ((void (*)(id, SEL, id))objc_msgSend)(obj, sel_registerName("setOneTimePassword:"), otp);
    }
    if ([obj respondsToSelector:sel_registerName("setRoutingInfo:")]) {
        ((void (*)(id, SEL, uint64_t))objc_msgSend)(obj, sel_registerName("setRoutingInfo:"), rinfo);
    }
    static int s_logged_ak_sels = 0;
    if (__atomic_exchange_n(&s_logged_ak_sels, 1, __ATOMIC_RELAXED) == 0) {
        char buf[220];
        snprintf(buf, sizeof(buf),
                 "AKAnisetteData setters lu=%d dd=%d ts=%d rinfo_len=%zu",
                 [obj respondsToSelector:sel_registerName("setLocalUserID:")] ? 1 : 0,
                 [obj respondsToSelector:sel_registerName("setDeviceDescription:")] ? 1 : 0,
                 [obj respondsToSelector:sel_registerName("setTimestamp:")] ? 1 : 0,
                 (size_t)rinfoStr.length);
        unixnu_diag_log(buf);
    }
    return obj;
}

static void
unixnu_apply_gsa_identity_to_request(NSMutableURLRequest *req, bool include_md)
{
    if (req == nil || ![req isKindOfClass:[NSMutableURLRequest class]]) {
        return;
    }
    NSURL *url = req.URL;
    bool is_gsa = unixnu_is_gsa_url(url);
    bool is_icloud = unixnu_is_icloud_https_url(url);
    if (!is_gsa && !is_icloud) {
        return;
    }
    NSDictionary *hdrs = unixnu_fetch_anisette_headers();
    if (hdrs == nil) {
        return;
    }
    NSString *mid = hdrs[@"X-Apple-I-MD-M"];
    NSString *otp = hdrs[@"X-Apple-I-MD"];
    NSString *lu = hdrs[@"X-Apple-I-MD-LU"];
    NSString *rinfo = [hdrs[@"X-Apple-I-MD-RINFO"] description];
    NSString *gsaClient = hdrs[@"X-UniXNU-GSA-Client-Info"] ?: hdrs[@"X-MMe-Client-Info"];
    NSString *gsaDevId = hdrs[@"X-UniXNU-GSA-Device-Id"] ?: hdrs[@"X-Mme-Device-Id"];

    if (include_md) {
        if (mid.length > 0) [req setValue:mid forHTTPHeaderField:@"X-Apple-I-MD-M"];
        if (otp.length > 0) [req setValue:otp forHTTPHeaderField:@"X-Apple-I-MD"];
        if (rinfo.length > 0) [req setValue:rinfo forHTTPHeaderField:@"X-Apple-I-MD-RINFO"];
    }
    if (lu.length > 0) {
        [req setValue:lu forHTTPHeaderField:@"X-Apple-I-MD-LU"];
    }
    if (gsaClient.length > 0) {
        [req setValue:gsaClient forHTTPHeaderField:@"X-MMe-Client-Info"];
    }
    if (gsaDevId.length > 0) {
        [req setValue:gsaDevId forHTTPHeaderField:@"X-Mme-Device-Id"];
        [req setValue:gsaDevId forHTTPHeaderField:@"X-Apple-I-Provisioning-Device-Id"];
        if (is_icloud) {
            [req setValue:gsaDevId forHTTPHeaderField:@"Device-UDID"];
            if ([req valueForHTTPHeaderField:@"X-Apple-Device-Id"] != nil) {
                [req setValue:gsaDevId forHTTPHeaderField:@"X-Apple-Device-Id"];
            }
            if ([req valueForHTTPHeaderField:@"X-Client-UDID"] != nil) {
                [req setValue:gsaDevId forHTTPHeaderField:@"X-Client-UDID"];
            }
        }
    }
}

/* --- AKNativeAnisetteService hooks --- */

static void (*orig_nat_fetch_anisette)(id, SEL, BOOL, void (^)(id, NSError *));
static void
hook_nat_fetch_anisette(id self, SEL _cmd, BOOL shouldProvision, void (^completion)(id, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            NSDictionary *hdrs = unixnu_fetch_anisette_headers();
            id data = unixnu_build_ak_anisette_data(hdrs);
            if (data != nil) {
                cb(data, nil);
                return;
            }
            void (*fn)(id, SEL, BOOL, void (^)(id, NSError *)) =
                __atomic_load_n(&orig_nat_fetch_anisette, __ATOMIC_ACQUIRE);
            if (fn != NULL) {
                fn(self, _cmd, shouldProvision, cb);
            } else {
                cb(nil, nil);
            }
        });
        return;
    }
    void (*fn)(id, SEL, BOOL, void (^)(id, NSError *)) =
        __atomic_load_n(&orig_nat_fetch_anisette, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, shouldProvision, completion);
    }
}

static void (*orig_nat_prov)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_nat_prov(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(BOOL, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            bool ok = (unixnu_fetch_anisette_headers() != nil);
            cb(ok ? YES : NO, nil);
        });
        return;
    }
    void (*fn)(id, SEL, void (^)(BOOL, NSError *)) = __atomic_load_n(&orig_nat_prov, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, completion);
    }
}

static void (*orig_nat_sync)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_nat_sync(id self, SEL _cmd, id simData, void (^completion)(BOOL, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        /* Never call /reprovision during sync: rotating MID mid-login invalidates SRP/PET. */
        void (^cb)(BOOL, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            cb(YES, nil);
        });
        return;
    }
    void (*fn)(id, SEL, id, void (^)(BOOL, NSError *)) = __atomic_load_n(&orig_nat_sync, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, simData, completion);
    }
}

static id (*orig_nat_tq_data_rinfo_err)(id, SEL, NSError *__autoreleasing *);
static id
hook_nat_tq_data_rinfo_err(id self, SEL _cmd, NSError *__autoreleasing *error)
{
    char url[256];
    if (g_is_akd && unixnu_read_anisette_url(url, sizeof(url))) {
        id data = unixnu_build_ak_anisette_data(unixnu_fetch_anisette_headers());
        if (data != nil) {
            if (error != NULL) *error = nil;
            return data;
        }
    }
    id (*fn)(id, SEL, NSError *__autoreleasing *) =
        __atomic_load_n(&orig_nat_tq_data_rinfo_err, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd, error) : nil;
}

static id (*orig_nat_tq_data_dsid_err)(id, SEL, uint64_t, NSError *__autoreleasing *);
static id
hook_nat_tq_data_dsid_err(id self, SEL _cmd, uint64_t dsid, NSError *__autoreleasing *error)
{
    char url[256];
    if (g_is_akd && unixnu_read_anisette_url(url, sizeof(url))) {
        id data = unixnu_build_ak_anisette_data(unixnu_fetch_anisette_headers());
        if (data != nil) {
            if (error != NULL) *error = nil;
            return data;
        }
    }
    id (*fn)(id, SEL, uint64_t, NSError *__autoreleasing *) =
        __atomic_load_n(&orig_nat_tq_data_dsid_err, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd, dsid, error) : nil;
}

static void (*orig_nat_tq_sync)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_nat_tq_sync(id self, SEL _cmd, id simData, void (^completion)(BOOL, NSError *))
{
    char url[256];
    if (g_is_akd && completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(BOOL, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            cb(YES, nil);
        });
        return;
    }
    void (*fn)(id, SEL, id, void (^)(BOOL, NSError *)) = __atomic_load_n(&orig_nat_tq_sync, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, simData, completion);
    }
}

static void (*orig_nat_erase)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_nat_erase(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(BOOL, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            (void)unixnu_reprovision_anisette();
            cb(YES, nil);
        });
        return;
    }
    void (*fn)(id, SEL, void (^)(BOOL, NSError *)) = __atomic_load_n(&orig_nat_erase, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, completion);
    }
}

static BOOL (*orig_nat_vm_baa_exempt)(id, SEL);
static BOOL
hook_nat_vm_baa_exempt(id self, SEL _cmd)
{
    char url[256];
    if (unixnu_read_anisette_url(url, sizeof(url))) {
        return YES;
    }
    BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_nat_vm_baa_exempt, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd) : NO;
}

/* --- BAA Exemption (AKDevice + AKStrongDeviceIdentitySigner) --- */

static BOOL (*orig_ak_device_strong_id)(id, SEL);
static BOOL
hook_ak_device_strong_id(id self, SEL _cmd)
{
    char url[256];
    if (unixnu_read_anisette_url(url, sizeof(url))) {
        return NO;
    }
    BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_ak_device_strong_id, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd) : NO;
}

static void (*orig_ak_should_exclude_baa)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_ak_should_exclude_baa(id self, SEL _cmd, id procName, id hostName, void (^completion)(BOOL, NSError *))
{
    char url[256];
    if (unixnu_read_anisette_url(url, sizeof(url))) {
        if (completion != nil) {
            void (^cb)(BOOL, NSError *) = [completion copy];
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                cb(YES, nil);
            });
        }
        return;
    }
    void (*fn)(id, SEL, id, id, void (^)(BOOL, NSError *)) =
        __atomic_load_n(&orig_ak_should_exclude_baa, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, procName, hostName, completion);
    }
}

/* --- AKAnisetteProvisioningService XPC delegate hooks (inside akd) --- */

static void (*orig_svc_fetch)(id, SEL, id, BOOL, void (^)(id, NSError *));
static void
hook_svc_fetch(id self, SEL _cmd, id ctx, BOOL prov, void (^completion)(id, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            id data = unixnu_build_ak_anisette_data(unixnu_fetch_anisette_headers());
            if (data != nil) {
                cb(data, nil);
                return;
            }
            void (*fn)(id, SEL, id, BOOL, void (^)(id, NSError *)) =
                __atomic_load_n(&orig_svc_fetch, __ATOMIC_ACQUIRE);
            if (fn != NULL) {
                fn(self, _cmd, ctx, prov, cb);
            } else {
                cb(nil, nil);
            }
        });
        return;
    }
    void (*fn)(id, SEL, id, BOOL, void (^)(id, NSError *)) = __atomic_load_n(&orig_svc_fetch, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, ctx, prov, completion);
    }
}

static void (*orig_svc_fetch_dev)(id, SEL, BOOL, id, void (^)(id, NSError *));
static void
hook_svc_fetch_dev(id self, SEL _cmd, BOOL prov, id device, void (^completion)(id, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            id data = unixnu_build_ak_anisette_data(unixnu_fetch_anisette_headers());
            if (data != nil) {
                cb(data, nil);
                return;
            }
            void (*fn)(id, SEL, BOOL, id, void (^)(id, NSError *)) =
                __atomic_load_n(&orig_svc_fetch_dev, __ATOMIC_ACQUIRE);
            if (fn != NULL) {
                fn(self, _cmd, prov, device, cb);
            } else {
                cb(nil, nil);
            }
        });
        return;
    }
    void (*fn)(id, SEL, BOOL, id, void (^)(id, NSError *)) =
        __atomic_load_n(&orig_svc_fetch_dev, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, prov, device, completion);
    }
}

static void (*orig_svc_fetch_dev_priv)(id, SEL, BOOL, id, void (^)(id, NSError *));
static void
hook_svc_fetch_dev_priv(id self, SEL _cmd, BOOL prov, id device, void (^completion)(id, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            id data = unixnu_build_ak_anisette_data(unixnu_fetch_anisette_headers());
            if (data != nil) {
                cb(data, nil);
                return;
            }
            void (*fn)(id, SEL, BOOL, id, void (^)(id, NSError *)) =
                __atomic_load_n(&orig_svc_fetch_dev_priv, __ATOMIC_ACQUIRE);
            if (fn != NULL) {
                fn(self, _cmd, prov, device, cb);
            } else {
                cb(nil, nil);
            }
        });
        return;
    }
    void (*fn)(id, SEL, BOOL, id, void (^)(id, NSError *)) =
        __atomic_load_n(&orig_svc_fetch_dev_priv, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, prov, device, completion);
    }
}

static id (*orig_svc_data_dev_prov)(id, SEL, id, BOOL);
static id
hook_svc_data_dev_prov(id self, SEL _cmd, id device, BOOL prov)
{
    char url[256];
    if (unixnu_read_anisette_url(url, sizeof(url))) {
        id data = unixnu_build_ak_anisette_data(unixnu_fetch_anisette_headers());
        if (data != nil) {
            return data;
        }
    }
    id (*fn)(id, SEL, id, BOOL) = __atomic_load_n(&orig_svc_data_dev_prov, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd, device, prov) : nil;
}

static void (*orig_svc_prov_ctx)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_svc_prov_ctx(id self, SEL _cmd, id ctx, void (^completion)(BOOL, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(BOOL, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            cb(unixnu_fetch_anisette_headers() != nil ? YES : NO, nil);
        });
        return;
    }
    void (*fn)(id, SEL, id, void (^)(BOOL, NSError *)) = __atomic_load_n(&orig_svc_prov_ctx, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, ctx, completion);
    }
}

static void (*orig_svc_prov_dev)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_svc_prov_dev(id self, SEL _cmd, id dev, void (^completion)(BOOL, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(BOOL, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            cb(unixnu_fetch_anisette_headers() != nil ? YES : NO, nil);
        });
        return;
    }
    void (*fn)(id, SEL, id, void (^)(BOOL, NSError *)) = __atomic_load_n(&orig_svc_prov_dev, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, dev, completion);
    }
}

static void (*orig_svc_sync_ctx)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_svc_sync_ctx(id self, SEL _cmd, id ctx, id simData, void (^completion)(BOOL, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(BOOL, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            cb(YES, nil);
        });
        return;
    }
    void (*fn)(id, SEL, id, id, void (^)(BOOL, NSError *)) = __atomic_load_n(&orig_svc_sync_ctx, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, ctx, simData, completion);
    }
}

static void (*orig_svc_sync_dev)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_svc_sync_dev(id self, SEL _cmd, id simData, id dev, void (^completion)(BOOL, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(BOOL, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            cb(YES, nil);
        });
        return;
    }
    void (*fn)(id, SEL, id, id, void (^)(BOOL, NSError *)) = __atomic_load_n(&orig_svc_sync_dev, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, simData, dev, completion);
    }
}

static void (*orig_svc_erase_dev)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_svc_erase_dev(id self, SEL _cmd, id dev, void (^completion)(BOOL, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(BOOL, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            (void)unixnu_reprovision_anisette();
            cb(YES, nil);
        });
        return;
    }
    void (*fn)(id, SEL, id, void (^)(BOOL, NSError *)) = __atomic_load_n(&orig_svc_erase_dev, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, dev, completion);
    }
}

static void (*orig_svc_reset_id)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_svc_reset_id(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(BOOL, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            (void)unixnu_reprovision_anisette();
            cb(YES, nil);
        });
        return;
    }
    void (*fn)(id, SEL, void (^)(BOOL, NSError *)) = __atomic_load_n(&orig_svc_reset_id, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, completion);
    }
}

static void (*orig_svc_set_time_adj)(id, SEL, id, void (^)(uint64_t, NSError *));
static void
hook_svc_set_time_adj(id self, SEL _cmd, id serverTime, void (^completion)(uint64_t, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(uint64_t, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            cb(0ULL, nil);
        });
        return;
    }
    void (*fn)(id, SEL, id, void (^)(uint64_t, NSError *)) =
        __atomic_load_n(&orig_svc_set_time_adj, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, serverTime, completion);
    }
}

static void (*orig_svc_refresh_baa)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_svc_refresh_baa(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(BOOL, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            cb(YES, nil);
        });
        return;
    }
    void (*fn)(id, SEL, void (^)(BOOL, NSError *)) = __atomic_load_n(&orig_svc_refresh_baa, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, completion);
    }
}

/* --- AKAnisetteProvisioningController client hooks --- */

static id (*orig_apc_data_err)(id, SEL, NSError *__autoreleasing *);
static id
hook_apc_data_err(id self, SEL _cmd, NSError *__autoreleasing *error)
{
    char url[256];
    if (unixnu_read_anisette_url(url, sizeof(url))) {
        id data = unixnu_build_ak_anisette_data(unixnu_fetch_anisette_headers());
        if (data != nil) {
            if (error != NULL) *error = nil;
            return data;
        }
    }
    id (*fn)(id, SEL, NSError *__autoreleasing *) = __atomic_load_n(&orig_apc_data_err, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd, error) : nil;
}

static void (*orig_apc_data_comp)(id, SEL, void (^)(id, NSError *));
static void
hook_apc_data_comp(id self, SEL _cmd, void (^completion)(id, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            id data = unixnu_build_ak_anisette_data(unixnu_fetch_anisette_headers());
            if (data != nil) {
                cb(data, nil);
                return;
            }
            void (*fn)(id, SEL, void (^)(id, NSError *)) = __atomic_load_n(&orig_apc_data_comp, __ATOMIC_ACQUIRE);
            if (fn != NULL) fn(self, _cmd, cb);
            else cb(nil, nil);
        });
        return;
    }
    void (*fn)(id, SEL, void (^)(id, NSError *)) = __atomic_load_n(&orig_apc_data_comp, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd, completion);
}

static id (*orig_apc_req_err)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_apc_req_err(id self, SEL _cmd, id req, NSError *__autoreleasing *error)
{
    char url[256];
    if (unixnu_read_anisette_url(url, sizeof(url))) {
        id data = unixnu_build_ak_anisette_data(unixnu_fetch_anisette_headers());
        if (data != nil) {
            if (error != NULL) *error = nil;
            return data;
        }
    }
    id (*fn)(id, SEL, id, NSError *__autoreleasing *) = __atomic_load_n(&orig_apc_req_err, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd, req, error) : nil;
}

static void (*orig_apc_req_comp)(id, SEL, id, void (^)(id, NSError *));
static void
hook_apc_req_comp(id self, SEL _cmd, id req, void (^completion)(id, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            id data = unixnu_build_ak_anisette_data(unixnu_fetch_anisette_headers());
            if (data != nil) {
                cb(data, nil);
                return;
            }
            void (*fn)(id, SEL, id, void (^)(id, NSError *)) = __atomic_load_n(&orig_apc_req_comp, __ATOMIC_ACQUIRE);
            if (fn != NULL) fn(self, _cmd, req, cb);
            else cb(nil, nil);
        });
        return;
    }
    void (*fn)(id, SEL, id, void (^)(id, NSError *)) = __atomic_load_n(&orig_apc_req_comp, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd, req, completion);
}

static id (*orig_apc_fetch_err)(id, SEL, BOOL, NSError *__autoreleasing *);
static id
hook_apc_fetch_err(id self, SEL _cmd, BOOL prov, NSError *__autoreleasing *error)
{
    char url[256];
    if (unixnu_read_anisette_url(url, sizeof(url))) {
        id data = unixnu_build_ak_anisette_data(unixnu_fetch_anisette_headers());
        if (data != nil) {
            if (error != NULL) *error = nil;
            return data;
        }
    }
    id (*fn)(id, SEL, BOOL, NSError *__autoreleasing *) = __atomic_load_n(&orig_apc_fetch_err, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd, prov, error) : nil;
}

static void (*orig_apc_fetch_comp)(id, SEL, BOOL, void (^)(id, NSError *));
static void
hook_apc_fetch_comp(id self, SEL _cmd, BOOL prov, void (^completion)(id, NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            id data = unixnu_build_ak_anisette_data(unixnu_fetch_anisette_headers());
            if (data != nil) {
                cb(data, nil);
                return;
            }
            void (*fn)(id, SEL, BOOL, void (^)(id, NSError *)) =
                __atomic_load_n(&orig_apc_fetch_comp, __ATOMIC_ACQUIRE);
            if (fn != NULL) fn(self, _cmd, prov, cb);
            else cb(nil, nil);
        });
        return;
    }
    void (*fn)(id, SEL, BOOL, void (^)(id, NSError *)) = __atomic_load_n(&orig_apc_fetch_comp, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd, prov, completion);
}

static void (*orig_apc_set_time_adj)(id, SEL, id, void (^)(NSError *));
static void
hook_apc_set_time_adj(id self, SEL _cmd, id serverTime, void (^completion)(NSError *))
{
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            cb(nil);
        });
        return;
    }
    void (*fn)(id, SEL, id, void (^)(NSError *)) = __atomic_load_n(&orig_apc_set_time_adj, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd, serverTime, completion);
}

/* --- AKAppleIDPushHelperService (akd APNs fast-nil, cmd=100 guard, optional token file) --- */

static NSData *(*orig_ak_public_aps_token)(id, SEL);
static _Thread_local int t_in_ak_aps_probe = 0;

static NSData *
hook_ak_public_aps_token(id self, SEL _cmd)
{
    NSData *(*fn)(id, SEL) = __atomic_load_n(&orig_ak_public_aps_token, __ATOMIC_ACQUIRE);
    if (g_disabled || t_in_ak_aps_probe > 0 || self == nil) {
        return fn != NULL ? fn(self, _cmd) : nil;
    }
    Class cls = object_getClass(self);
    Ivar q_ivar = cls != Nil ? class_getInstanceVariable(cls, "_pushServiceQueue") : NULL;
    Ivar conn_ivar = cls != Nil ? class_getInstanceVariable(cls, "_apsConnection") : NULL;
    if (q_ivar == NULL || conn_ivar == NULL || ivar_getOffset(q_ivar) <= 0 || ivar_getOffset(conn_ivar) <= 0) {
        return fn != NULL ? fn(self, _cmd) : nil;
    }
    id q_obj = object_getIvar(self, q_ivar);
    if (q_obj == nil) {
        return fn != NULL ? fn(self, _cmd) : nil;
    }
    dispatch_queue_t q = (dispatch_queue_t)q_obj;
    __block bool has_conn = false;
    __block bool has_tok = false;
    SEL pub_sel = sel_registerName("publicToken");

    t_in_ak_aps_probe++;
    const char *cur_lbl = dispatch_queue_get_label(DISPATCH_CURRENT_QUEUE_LABEL);
    const char *q_lbl = dispatch_queue_get_label(q);
    if (cur_lbl != NULL && q_lbl != NULL && q_lbl[0] != '\0' && strcmp(cur_lbl, q_lbl) == 0) {
        id conn = object_getIvar(self, conn_ivar);
        has_conn = (conn != nil);
        if (conn != nil && [conn respondsToSelector:pub_sel]) {
            NSData *tok = ((NSData *(*)(id, SEL))objc_msgSend)(conn, pub_sel);
            has_tok = (tok != nil);
        }
    } else {
        dispatch_sync(q, ^{
            id conn = object_getIvar(self, conn_ivar);
            has_conn = (conn != nil);
            if (conn != nil && [conn respondsToSelector:pub_sel]) {
                NSData *tok = ((NSData *(*)(id, SEL))objc_msgSend)(conn, pub_sel);
                has_tok = (tok != nil);
            }
        });
    }
    t_in_ak_aps_probe--;

    if (has_conn && !has_tok) {
        unixnu_log("unixnu_ios_auth[akd]: _publicAPSToken fast-nil (skip 30s wait while apsd connects)\n");
        return nil;
    }
    return fn != NULL ? fn(self, _cmd) : nil;
}

static BOOL (*orig_ak_should_process_push)(id, SEL, id, id);
static BOOL
hook_ak_should_process_push(id self, SEL _cmd, id message, id account)
{
    if (g_is_akd && !g_disabled && message != nil) {
        SEL cmd_sel = sel_registerName("command");
        if ([message respondsToSelector:cmd_sel]) {
            NSUInteger cmd = ((NSUInteger (*)(id, SEL))objc_msgSend)(message, cmd_sel);
            /* Suppress ONLY command 100 (AKPushMessageCommandShowLoginCode) which calls non-SEP adid. */
            if (cmd == 100u) {
                unixnu_log("unixnu_ios_auth[akd]: suppress 2FA login-code push cmd=100\n");
                return NO;
            }
        }
    }
    BOOL (*fn)(id, SEL, id, id) = __atomic_load_n(&orig_ak_should_process_push, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd, message, account) : NO;
}

static pthread_mutex_t g_apns_tok_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_apns_tok_checked_ms = 0LL;
static char g_apns_tok_cached[UNIXNU_AUTH_APNS_TOKEN_MAX_HEX + 1u] = "";

static bool
unixnu_parse_hex_token(const char *raw, char *out, size_t cap)
{
    if (out != NULL && cap > 0u) out[0] = '\0';
    if (raw == NULL || out == NULL || cap <= UNIXNU_AUTH_APNS_TOKEN_MAX_HEX) return false;
    while (*raw == ' ' || *raw == '\t' || *raw == '\r' || *raw == '\n') raw++;
    size_t len = 0u;
    while (raw[len] != '\0' && raw[len] != '\r' && raw[len] != '\n' && raw[len] != ' ' && raw[len] != '\t') {
        char c = raw[len];
        bool is_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!is_hex || len >= UNIXNU_AUTH_APNS_TOKEN_MAX_HEX) {
            return false;
        }
        out[len++] = c;
    }
    if (len < UNIXNU_AUTH_APNS_TOKEN_MIN_HEX || (len & 1u) != 0u) {
        out[0] = '\0';
        return false;
    }
    out[len] = '\0';
    return true;
}

static bool
unixnu_read_apns_token_file(char *out, size_t cap)
{
    int64_t now = unixnu_monotonic_ms();
    pthread_mutex_lock(&g_apns_tok_mu);
    if (g_apns_tok_checked_ms != 0LL && (now - g_apns_tok_checked_ms) < UNIXNU_AUTH_RETRY_TTL_MS) {
        bool ok = (g_apns_tok_cached[0] != '\0');
        if (ok && out != NULL && cap > 0u) strlcpy(out, g_apns_tok_cached, cap);
        pthread_mutex_unlock(&g_apns_tok_mu);
        return ok;
    }
    pthread_mutex_unlock(&g_apns_tok_mu);

    char tok[UNIXNU_AUTH_APNS_TOKEN_MAX_HEX + 1u];
    tok[0] = '\0';
    int fd = unixnu_open_retry(UNIXNU_AUTH_APNS_TOKEN_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= (off_t)UNIXNU_AUTH_APNS_TOKEN_MIN_HEX &&
            st.st_size <= 256) {
            char raw[257];
            ssize_t n = read(fd, raw, 256);
            if (n > 0) {
                raw[n] = '\0';
                (void)unixnu_parse_hex_token(raw, tok, sizeof(tok));
            }
        }
        close(fd);
    }

    pthread_mutex_lock(&g_apns_tok_mu);
    strlcpy(g_apns_tok_cached, tok, sizeof(g_apns_tok_cached));
    g_apns_tok_checked_ms = now;
    bool ok = (g_apns_tok_cached[0] != '\0');
    if (ok && out != NULL && cap > 0u) strlcpy(out, g_apns_tok_cached, cap);
    pthread_mutex_unlock(&g_apns_tok_mu);
    return ok;
}

static NSString *(*orig_ak_public_aps_token_string)(id, SEL);
static NSString *
hook_ak_public_aps_token_string(id self, SEL _cmd)
{
    if (!g_disabled) {
        char tok[UNIXNU_AUTH_APNS_TOKEN_MAX_HEX + 1u];
        if (unixnu_read_apns_token_file(tok, sizeof(tok))) {
            NSString *nsTok = [NSString stringWithUTF8String:tok];
            if (nsTok.length >= UNIXNU_AUTH_APNS_TOKEN_MIN_HEX) {
                return nsTok;
            }
        }
    }
    NSString *(*fn)(id, SEL) = __atomic_load_n(&orig_ak_public_aps_token_string, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd) : nil;
}

/* --- AIASSession GSA 4-tuple & Request.cpd alignment (akd only) --- */

static id (*orig_aias_req_with_url)(id, SEL, id, id, id, id, id, id, id, id);
static _Thread_local int t_in_aias_hook = 0;

static id
hook_aias_request_with_url(id self, SEL _cmd, id url, id data, id clientInfo,
                           id proxiedClientInfo, id companionClientInfo,
                           id teamId, id clientId, id additionalHeaders)
{
    id (*fn)(id, SEL, id, id, id, id, id, id, id, id) =
        __atomic_load_n(&orig_aias_req_with_url, __ATOMIC_ACQUIRE);
    id effData = data;
    id effClientInfo = clientInfo;
    id effAddHdrs = additionalHeaders;

    if (t_in_aias_hook == 0 && g_is_akd && !g_disabled &&
        [url isKindOfClass:[NSURL class]] && unixnu_is_gsa_url((NSURL *)url)) {
        t_in_aias_hook++;
        NSDictionary *hdrs = unixnu_fetch_anisette_headers();
        NSString *gsaCi = hdrs[@"X-UniXNU-GSA-Client-Info"] ?: hdrs[@"X-MMe-Client-Info"];
        NSString *gsaDevId = hdrs[@"X-UniXNU-GSA-Device-Id"] ?: hdrs[@"X-Mme-Device-Id"];
        if ([gsaCi isKindOfClass:[NSString class]] && gsaCi.length > 0 &&
            [gsaDevId isKindOfClass:[NSString class]] && gsaDevId.length > 0) {
            effClientInfo = gsaCi;
            NSMutableDictionary *mHdrs = [additionalHeaders isKindOfClass:[NSDictionary class]]
                ? [(NSDictionary *)additionalHeaders mutableCopy]
                : [NSMutableDictionary dictionaryWithCapacity:8];
            /* Avoid AIASSession warning: X-MMe-Client-Info is supplied via effClientInfo. */
            NSMutableArray *ciRemove = nil;
            for (id hk in mHdrs) {
                if ([hk isKindOfClass:[NSString class]] &&
                    [(NSString *)hk caseInsensitiveCompare:@"X-MMe-Client-Info"] == NSOrderedSame) {
                    if (ciRemove == nil) ciRemove = [NSMutableArray arrayWithCapacity:2];
                    [ciRemove addObject:hk];
                }
            }
            if (ciRemove != nil) [mHdrs removeObjectsForKeys:ciRemove];
            unixnu_dict_set_ci(mHdrs, @"X-Mme-Device-Id", gsaDevId);
            if (mHdrs[@"X-Apple-I-Provisioning-Device-Id"] != nil) {
                unixnu_dict_set_ci(mHdrs, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
            }
            static NSString *const kAniKeys[] = {
                @"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
            };
            for (size_t i = 0; i < sizeof(kAniKeys) / sizeof(kAniKeys[0]); i++) {
                id v = hdrs[kAniKeys[i]];
                if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
                    unixnu_dict_set_ci(mHdrs, kAniKeys[i], v);
                }
            }
            effAddHdrs = [mHdrs copy];

            if ([data isKindOfClass:[NSDictionary class]]) {
                NSDictionary *dataDict = (NSDictionary *)data;
                id cpdObj = dataDict[@"cpd"];
                if ([cpdObj isKindOfClass:[NSDictionary class]]) {
                    NSMutableDictionary *mData = [dataDict mutableCopy];
                    NSMutableDictionary *mCpd = [(NSDictionary *)cpdObj mutableCopy];
                    unixnu_dict_set_ci(mCpd, @"X-Mme-Device-Id", gsaDevId);
                    if (mCpd[@"X-MMe-Client-Info"] != nil) {
                        unixnu_dict_set_ci(mCpd, @"X-MMe-Client-Info", gsaCi);
                    }
                    if (mCpd[@"X-Apple-I-Provisioning-Device-Id"] != nil) {
                        unixnu_dict_set_ci(mCpd, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
                    }
                    for (size_t i = 0; i < sizeof(kAniKeys) / sizeof(kAniKeys[0]); i++) {
                        NSString *k = kAniKeys[i];
                        id v = hdrs[k];
                        if (![v isKindOfClass:[NSString class]] || [(NSString *)v length] == 0) {
                            continue;
                        }
                        if ([k isEqualToString:@"X-Apple-I-MD-RINFO"] && [mCpd[k] isKindOfClass:[NSNumber class]]) {
                            uint64_t rv = rw_anisette_parse_rinfo([(NSString *)v UTF8String]);
                            unixnu_dict_set_ci(mCpd, k, @(rv));
                        } else {
                            unixnu_dict_set_ci(mCpd, k, v);
                        }
                    }
                    mData[@"cpd"] = [mCpd copy];
                    effData = [mData copy];
                }
            }
            if (g_is_akd) {
                NSURL *u = (NSURL *)url;
                NSString *op = nil;
                id cpdFinal = nil;
                if ([effData isKindOfClass:[NSDictionary class]]) {
                    id oObj = ((NSDictionary *)effData)[@"o"];
                    if ([oObj isKindOfClass:[NSString class]]) op = (NSString *)oObj;
                    cpdFinal = ((NSDictionary *)effData)[@"cpd"];
                }
                NSString *msg = [NSString stringWithFormat:
                    @"AIAS req host=%@ path=%@ op=%@ ci_ovr=1 team=%d cid=%d hdr_keys=[%@] cpd_keys=[%@] rinfo_type=%@",
                    u.host ?: @"-", u.path ?: @"-", op ?: @"-",
                    teamId != nil ? 1 : 0, clientId != nil ? 1 : 0,
                    unixnu_sorted_keys_summary(effAddHdrs),
                    unixnu_sorted_keys_summary(cpdFinal),
                    ([cpdFinal isKindOfClass:[NSDictionary class]] && ((NSDictionary *)cpdFinal)[@"X-Apple-I-MD-RINFO"] != nil)
                        ? NSStringFromClass([((NSDictionary *)cpdFinal)[@"X-Apple-I-MD-RINFO"] class]) : @"none"];
                unixnu_diag_log(msg.UTF8String);
            }
        } else if (g_is_akd) {
            NSURL *u = (NSURL *)url;
            NSString *msg = [NSString stringWithFormat:
                @"AIAS req host=%@ path=%@ ci_ovr=0 ani_ok=%d hdr_keys=[%@]",
                u.host ?: @"-", u.path ?: @"-", hdrs != nil ? 1 : 0,
                unixnu_sorted_keys_summary(additionalHeaders)];
            unixnu_diag_log(msg.UTF8String);
        }
        t_in_aias_hook--;
    }

    return fn != NULL
        ? fn(self, _cmd, url, effData, effClientInfo, proxiedClientInfo,
             companionClientInfo, teamId, clientId, effAddHdrs)
        : nil;
}

static void (*orig_aias_did_recv_data)(id, SEL, id, id, id);
static void
hook_aias_did_recv_data(id self, SEL _cmd, id session, id dataTask, id data)
{
    if (g_is_akd && !g_disabled && [dataTask isKindOfClass:[NSURLSessionTask class]] &&
        [data isKindOfClass:[NSData class]]) {
        NSURLSessionTask *task = (NSURLSessionTask *)dataTask;
        if ([task.response isKindOfClass:[NSHTTPURLResponse class]]) {
            NSHTTPURLResponse *hr = (NSHTTPURLResponse *)task.response;
            if (hr.statusCode >= 400) {
                NSData *nsd = (NSData *)data;
                const uint8_t *bytes = (const uint8_t *)nsd.bytes;
                char preview[241];
                preview[0] = '\0';
                /* Only preview HTML/text error bodies (never plist or credential material). */
                if (nsd.length > 0 && bytes != NULL && bytes[0] == '<') {
                    size_t n = nsd.length < 240 ? nsd.length : 240;
                    for (size_t i = 0; i < n; i++) {
                        uint8_t c = bytes[i];
                        preview[i] = (c >= 0x20 && c < 0x7f) ? (char)c : ' ';
                    }
                    preview[n] = '\0';
                }
                NSDictionary *rh = hr.allHeaderFields;
                NSString *msg = [NSString stringWithFormat:
                    @"AIAS http=%ld host=%@ path=%@ len=%lu ct=%@ srv=%@ via=%@ cache=%@ retry=%@ req_hdrs=[%@] body=%s",
                    (long)hr.statusCode,
                    hr.URL.host ?: @"-", hr.URL.path ?: @"-",
                    (unsigned long)nsd.length,
                    rh[@"Content-Type"] ?: @"-",
                    rh[@"Server"] ?: @"-",
                    rh[@"Via"] ?: @"-",
                    rh[@"X-Cache"] ?: @"-",
                    rh[@"Retry-After"] ?: @"-",
                    unixnu_sorted_keys_summary(task.currentRequest.allHTTPHeaderFields),
                    preview[0] != '\0' ? preview : "(non-html)"];
                unixnu_diag_log(msg.UTF8String);
            }
        }
    }
    void (*fn)(id, SEL, id, id, id) = __atomic_load_n(&orig_aias_did_recv_data, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, session, dataTask, data);
    }
}

static void (*orig_aias_did_complete)(id, SEL, id, id, id);
static void
hook_aias_did_complete(id self, SEL _cmd, id session, id taskObj, id errObj)
{
    if (g_is_akd && !g_disabled && [taskObj isKindOfClass:[NSURLSessionTask class]]) {
        NSURLSessionTask *task = (NSURLSessionTask *)taskObj;
        long code = 0;
        NSURL *u = task.currentRequest.URL ?: task.originalRequest.URL;
        if ([task.response isKindOfClass:[NSHTTPURLResponse class]]) {
            code = (long)((NSHTTPURLResponse *)task.response).statusCode;
        }
        NSError *err = [errObj isKindOfClass:[NSError class]] ? (NSError *)errObj : nil;
        NSString *msg = [NSString stringWithFormat:
            @"AIAS done http=%ld host=%@ path=%@ err=%@/%ld",
            code, u.host ?: @"-", u.path ?: @"-",
            err != nil ? err.domain : @"none",
            err != nil ? (long)err.code : 0L];
        unixnu_diag_log(msg.UTF8String);
    }
    void (*fn)(id, SEL, id, id, id) = __atomic_load_n(&orig_aias_did_complete, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, session, taskObj, errObj);
    }
}

/* --- AuthKit & AppleAccount Request Alignment --- */

static void (*orig_ak_sign_request)(id, SEL, NSMutableURLRequest *);
static void
hook_ak_sign_request(id self, SEL _cmd, NSMutableURLRequest *req)
{
    void (*fn)(id, SEL, NSMutableURLRequest *) = __atomic_load_n(&orig_ak_sign_request, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, req);
    }
    unixnu_apply_gsa_identity_to_request(req, true);
}

static void (*orig_ak_add_ani_hdrs)(id, SEL);
static void
hook_ak_add_ani_hdrs(id self, SEL _cmd)
{
    void (*fn)(id, SEL) = __atomic_load_n(&orig_ak_add_ani_hdrs, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd);
    if ([self isKindOfClass:[NSMutableURLRequest class]]) {
        unixnu_apply_gsa_identity_to_request((NSMutableURLRequest *)self, true);
    }
}

static void (*orig_ak_add_client_info_hdr)(id, SEL);
static void
hook_ak_add_client_info_hdr(id self, SEL _cmd)
{
    void (*fn)(id, SEL) = __atomic_load_n(&orig_ak_add_client_info_hdr, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd);
    if ([self isKindOfClass:[NSMutableURLRequest class]]) {
        unixnu_apply_gsa_identity_to_request((NSMutableURLRequest *)self, false);
    }
}

static void (*orig_ak_add_dev_udid_hdr)(id, SEL);
static void
hook_ak_add_dev_udid_hdr(id self, SEL _cmd)
{
    void (*fn)(id, SEL) = __atomic_load_n(&orig_ak_add_dev_udid_hdr, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd);
    if ([self isKindOfClass:[NSMutableURLRequest class]]) {
        unixnu_apply_gsa_identity_to_request((NSMutableURLRequest *)self, false);
    }
}

static void (*orig_ak_add_prov_udid_hdr)(id, SEL);
static void
hook_ak_add_prov_udid_hdr(id self, SEL _cmd)
{
    void (*fn)(id, SEL) = __atomic_load_n(&orig_ak_add_prov_udid_hdr, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd);
    if ([self isKindOfClass:[NSMutableURLRequest class]]) {
        unixnu_apply_gsa_identity_to_request((NSMutableURLRequest *)self, false);
    }
}

static void (*orig_aa_add_devid_hdr)(id, SEL);
static void
hook_aa_add_devid_hdr(id self, SEL _cmd)
{
    void (*fn)(id, SEL) = __atomic_load_n(&orig_aa_add_devid_hdr, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd);
    if ([self isKindOfClass:[NSMutableURLRequest class]]) {
        unixnu_apply_gsa_identity_to_request((NSMutableURLRequest *)self, false);
    }
}

static NSDictionary *(*orig_aa_dev_prov_info)(id, SEL);
static NSDictionary *
hook_aa_dev_prov_info(id self, SEL _cmd)
{
    char url[256];
    if (unixnu_read_anisette_url(url, sizeof(url))) {
        NSDictionary *hdrs = unixnu_fetch_anisette_headers();
        NSString *mid = [hdrs[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]] ? hdrs[@"X-Apple-I-MD-M"] : nil;
        NSString *otp = [hdrs[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] ? hdrs[@"X-Apple-I-MD"] : nil;
        if (mid.length > 0 && otp.length > 0) {
            return @{ @"mid_data" : mid, @"otp_data" : otp };
        }
    }
    NSDictionary *(*fn)(id, SEL) = __atomic_load_n(&orig_aa_dev_prov_info, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd) : nil;
}

/* --- Loopback NAC signer bridge (strictly Preferences/appleaccountd/accountsd/ind) --- */

struct unixnu_nac_conf {
    bool enabled;
    bool diag;
    uint16_t port;
    char nonce[UNIXNU_AUTH_NAC_NONCE_MAX_LEN + 1u];
};

static pthread_mutex_t g_nac_conf_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_nac_conf_ms = 0LL;
static struct unixnu_nac_conf g_nac_conf_cache;
static uint64_t g_nac_req_seq = 0ULL;
static uint32_t g_nac_diag_log_cnt = 0u;

static bool
unixnu_proc_wants_nac_hooks(void)
{
    return strcmp(g_proc, "Preferences") == 0 ||
           strcmp(g_proc, "appleaccountd") == 0 ||
           strcmp(g_proc, "accountsd") == 0 ||
           strcmp(g_proc, "ind") == 0;
}

static bool
unixnu_nac_parse_bool(const char *val, size_t len, bool *out_val)
{
    if (val == NULL || out_val == NULL || len == 0u || len > 5u) {
        return false;
    }
    char lo[8];
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)val[i];
        lo[i] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : (char)c;
    }
    lo[len] = '\0';
    if (strcmp(lo, "1") == 0 || strcmp(lo, "on") == 0 ||
        strcmp(lo, "true") == 0 || strcmp(lo, "yes") == 0) {
        *out_val = true;
        return true;
    }
    if (strcmp(lo, "0") == 0 || strcmp(lo, "off") == 0 ||
        strcmp(lo, "false") == 0 || strcmp(lo, "no") == 0) {
        *out_val = false;
        return true;
    }
    return false;
}

static bool
unixnu_nac_parse_endpoint(const char *val, size_t len, uint16_t *port_out)
{
    static const char k_lo[] = "127.0.0.1:";
    const size_t k_lo_len = sizeof(k_lo) - 1u;
    if (port_out != NULL) *port_out = 0u;
    if (val == NULL || port_out == NULL || len <= k_lo_len || len > k_lo_len + 5u) {
        return false;
    }
    if (memcmp(val, k_lo, k_lo_len) != 0) {
        return false;
    }
    uint32_t port = 0u;
    for (size_t i = k_lo_len; i < len; i++) {
        unsigned char c = (unsigned char)val[i];
        if (c < '0' || c > '9') return false;
        port = port * 10u + (uint32_t)(c - '0');
        if (port > 65535u) return false;
    }
    if (port == 0u || port > 65535u) return false;
    *port_out = (uint16_t)port;
    return true;
}

static bool
unixnu_nac_validate_nonce(const char *val, size_t len, char *out, size_t cap)
{
    if (out != NULL && cap > 0u) out[0] = '\0';
    if (val == NULL || out == NULL || cap <= UNIXNU_AUTH_NAC_NONCE_MAX_LEN) return false;
    if (len < UNIXNU_AUTH_NAC_NONCE_MIN_LEN || len > UNIXNU_AUTH_NAC_NONCE_MAX_LEN) return false;
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)val[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') || c == '-' || c == '_' || c == '.';
        if (!ok) {
            out[0] = '\0';
            return false;
        }
        out[i] = (char)c;
    }
    out[len] = '\0';
    return true;
}

static void
unixnu_nac_read_conf(struct unixnu_nac_conf *out)
{
    if (out == NULL) return;
    memset(out, 0, sizeof(*out));
    if (g_disabled || !unixnu_proc_wants_nac_hooks()) return;

    int64_t now_ms = unixnu_monotonic_ms();
    pthread_mutex_lock(&g_nac_conf_mu);
    if (g_nac_conf_ms != 0LL && (now_ms - g_nac_conf_ms) >= 0LL &&
        (now_ms - g_nac_conf_ms) < UNIXNU_AUTH_NAC_CONF_TTL_MS) {
        *out = g_nac_conf_cache;
        pthread_mutex_unlock(&g_nac_conf_mu);
        return;
    }
    pthread_mutex_unlock(&g_nac_conf_mu);

    struct unixnu_nac_conf parsed;
    memset(&parsed, 0, sizeof(parsed));
    int fd = unixnu_open_retry(UNIXNU_AUTH_NAC_CONF_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0u &&
            (st.st_mode & (S_IWGRP | S_IWOTH)) == 0u &&
            st.st_size > 0 && st.st_size <= (off_t)UNIXNU_AUTH_NAC_CONF_MAX_BYTES) {
            char raw[UNIXNU_AUTH_NAC_CONF_MAX_BYTES + 1u];
            ssize_t n;
            do {
                n = read(fd, raw, UNIXNU_AUTH_NAC_CONF_MAX_BYTES);
            } while (n < 0 && errno == EINTR);
            if (n > 0) {
                raw[n] = '\0';
                bool has_ep = false, has_nonce = false, disabled = false, invalid = false;
                uint16_t port = 0u;
                char nonce[UNIXNU_AUTH_NAC_NONCE_MAX_LEN + 1u];
                nonce[0] = '\0';
                size_t pos = 0u;
                while (pos < (size_t)n) {
                    size_t ls = pos;
                    while (pos < (size_t)n && raw[pos] != '\n') {
                        if (raw[pos] == '\0') { invalid = true; break; }
                        pos++;
                    }
                    if (invalid) break;
                    size_t le = pos;
                    if (pos < (size_t)n && raw[pos] == '\n') pos++;
                    if (le > ls && raw[le - 1u] == '\r') le--;
                    while (ls < le && (raw[ls] == ' ' || raw[ls] == '\t')) ls++;
                    while (le > ls && (raw[le - 1u] == ' ' || raw[le - 1u] == '\t')) le--;
                    if (ls >= le || raw[ls] == '#') continue;
                    const char *line = raw + ls;
                    size_t llen = le - ls;
                    const char *eq = (const char *)memchr(line, '=', llen);
                    if (eq == NULL) { invalid = true; break; }
                    size_t klen = (size_t)(eq - line);
                    while (klen > 0u && (line[klen - 1u] == ' ' || line[klen - 1u] == '\t')) klen--;
                    const char *val = eq + 1;
                    size_t vlen = llen - (size_t)(val - line);
                    while (vlen > 0u && (*val == ' ' || *val == '\t')) { val++; vlen--; }
                    while (vlen > 0u && (val[vlen - 1u] == ' ' || val[vlen - 1u] == '\t')) vlen--;
                    if (klen == 8u && memcmp(line, "endpoint", 8u) == 0) {
                        if (!unixnu_nac_parse_endpoint(val, vlen, &port)) { invalid = true; break; }
                        has_ep = true;
                    } else if (klen == 5u && memcmp(line, "nonce", 5u) == 0) {
                        if (!unixnu_nac_validate_nonce(val, vlen, nonce, sizeof(nonce))) { invalid = true; break; }
                        has_nonce = true;
                    } else if (klen == 4u && memcmp(line, "diag", 4u) == 0) {
                        bool dv = false;
                        if (unixnu_nac_parse_bool(val, vlen, &dv)) parsed.diag = dv;
                    } else if (klen == 7u && memcmp(line, "enabled", 7u) == 0) {
                        bool ev = true;
                        if (!unixnu_nac_parse_bool(val, vlen, &ev)) { invalid = true; break; }
                        disabled = !ev;
                    }
                }
                if (!invalid && !disabled && has_ep && has_nonce) {
                    parsed.enabled = true;
                    parsed.port = port;
                    strlcpy(parsed.nonce, nonce, sizeof(parsed.nonce));
                }
            }
        }
        close(fd);
    }

    pthread_mutex_lock(&g_nac_conf_mu);
    g_nac_conf_ms = now_ms;
    g_nac_conf_cache = parsed;
    *out = parsed;
    pthread_mutex_unlock(&g_nac_conf_mu);
}

static bool
unixnu_nac_io_all(int fd, void *buf, size_t len, bool is_write)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0u;
    while (off < len) {
        ssize_t r = is_write ? write(fd, p + off, len - off) : read(fd, p + off, len - off);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        off += (size_t)r;
    }
    return true;
}

static NSData *
unixnu_nac_bridge_sign(const struct unixnu_nac_conf *conf, NSData *body, const char **err_reason)
{
    if (err_reason != NULL) *err_reason = "bad_arg";
    if (conf == NULL || !conf->enabled || conf->port == 0u || conf->nonce[0] == '\0' ||
        body == nil || body.length == 0u || body.length > UNIXNU_AUTH_NAC_MAX_BODY_BYTES) {
        return nil;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        if (err_reason != NULL) *err_reason = "socket";
        return nil;
    }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        close(fd);
        if (err_reason != NULL) *err_reason = "fcntl";
        return nil;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_len = sizeof(addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(conf->port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc != 0) {
        if (errno != EINPROGRESS) {
            close(fd);
            if (err_reason != NULL) *err_reason = "connect";
            return nil;
        }
        struct pollfd pfd = { fd, POLLOUT, 0 };
        int pr;
        do {
            pr = poll(&pfd, 1, 2000);
        } while (pr < 0 && errno == EINTR);
        int so_err = 0;
        socklen_t so_len = sizeof(so_err);
        if (pr <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 || so_err != 0) {
            close(fd);
            if (err_reason != NULL) *err_reason = "connect_poll";
            return nil;
        }
    }
    if (fcntl(fd, F_SETFL, flags) != 0) {
        close(fd);
        if (err_reason != NULL) *err_reason = "fcntl_restore";
        return nil;
    }
    struct timeval snd_tv = { 4, 0 };
    struct timeval rcv_tv = { 8, 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd_tv, sizeof(snd_tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv_tv, sizeof(rcv_tv));

    uint64_t req_id = __atomic_add_fetch(&g_nac_req_seq, 1ULL, __ATOMIC_RELAXED);
    NSString *nonceStr = [NSString stringWithUTF8String:conf->nonce];
    NSString *bodyEnc = [body base64EncodedStringWithOptions:0];
    if (nonceStr == nil || bodyEnc == nil) {
        close(fd);
        if (err_reason != NULL) *err_reason = "encode";
        return nil;
    }
    NSDictionary *reqObj = @{
        @"op": @"nac-sign",
        @"nonce": nonceStr,
        @"request": @(req_id),
        @"body": bodyEnc,
    };
    NSData *wireReq = [NSJSONSerialization dataWithJSONObject:reqObj options:0 error:nil];
    if (wireReq == nil || wireReq.length == 0u || wireReq.length > UNIXNU_AUTH_NAC_MAX_FRAME_BYTES) {
        close(fd);
        if (err_reason != NULL) *err_reason = "json_req";
        return nil;
    }
    uint32_t reqLenNet = htonl((uint32_t)wireReq.length);
    if (!unixnu_nac_io_all(fd, &reqLenNet, sizeof(reqLenNet), true) ||
        !unixnu_nac_io_all(fd, (void *)wireReq.bytes, wireReq.length, true)) {
        close(fd);
        if (err_reason != NULL) *err_reason = "send";
        return nil;
    }
    uint32_t repLenNet = 0u;
    if (!unixnu_nac_io_all(fd, &repLenNet, sizeof(repLenNet), false)) {
        close(fd);
        if (err_reason != NULL) *err_reason = "recv_len";
        return nil;
    }
    uint32_t repLen = ntohl(repLenNet);
    if (repLen == 0u || repLen > UNIXNU_AUTH_NAC_MAX_REPLY_BYTES) {
        close(fd);
        if (err_reason != NULL) *err_reason = "bad_reply_len";
        return nil;
    }
    NSMutableData *wireRep = [NSMutableData dataWithLength:repLen];
    if (wireRep == nil || !unixnu_nac_io_all(fd, wireRep.mutableBytes, repLen, false)) {
        close(fd);
        if (err_reason != NULL) *err_reason = "recv_body";
        return nil;
    }
    close(fd);

    id parsed = [NSJSONSerialization JSONObjectWithData:wireRep options:0 error:nil];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        if (err_reason != NULL) *err_reason = "json_rep";
        return nil;
    }
    NSDictionary *rep = (NSDictionary *)parsed;
    id repNonce = rep[@"nonce"];
    id repReq = rep[@"request"];
    id repSig = rep[@"signature"];
    if (![repNonce isKindOfClass:[NSString class]] || ![(NSString *)repNonce isEqualToString:nonceStr] ||
        ![repReq isKindOfClass:[NSNumber class]] || [(NSNumber *)repReq unsignedLongLongValue] != req_id ||
        ![repSig isKindOfClass:[NSString class]] || [(NSString *)repSig length] == 0u) {
        if (err_reason != NULL) *err_reason = "rep_mismatch";
        return nil;
    }
    NSData *outSig = [[NSData alloc] initWithBase64EncodedString:(NSString *)repSig options:0];
    if (outSig == nil || outSig.length == 0u || outSig.length > UNIXNU_AUTH_NAC_MAX_SIG_BYTES) {
        if (err_reason != NULL) *err_reason = "b64_sig";
        return nil;
    }
    if (err_reason != NULL) *err_reason = "ok";
    return outSig;
}

static void (*orig_aa_absinthe_signer_sig)(id, SEL, NSData *, void (^)(NSData *, NSError *));
static void
hook_aa_absinthe_signer_sig(id self, SEL _cmd, NSData *data, void (^completion)(NSData *, NSError *))
{
    void (*orig_fn)(id, SEL, NSData *, void (^)(NSData *, NSError *)) =
        __atomic_load_n(&orig_aa_absinthe_signer_sig, __ATOMIC_ACQUIRE);
    struct unixnu_nac_conf conf;
    unixnu_nac_read_conf(&conf);
    size_t in_len = [data isKindOfClass:[NSData class]] ? (size_t)data.length : 0u;

    if (conf.enabled && completion != nil &&
        [data isKindOfClass:[NSData class]] && in_len > 0u && in_len <= UNIXNU_AUTH_NAC_MAX_BODY_BYTES) {
        void (^cb)(NSData *, NSError *) = [completion copy];
        NSData *bodyCopy = [data copy];
        struct unixnu_nac_conf confCopy = conf;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                const char *reason = "unknown";
                NSData *sig = unixnu_nac_bridge_sign(&confCopy, bodyCopy, &reason);
                if (__atomic_fetch_add(&g_nac_diag_log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
                    char buf[160];
                    if (sig != nil) {
                        snprintf(buf, sizeof(buf), "NAC bridge[%s] OK in=%zu sig=%lu",
                                 g_proc, in_len, (unsigned long)sig.length);
                    } else {
                        snprintf(buf, sizeof(buf), "NAC bridge[%s] fail in=%zu reason=%s",
                                 g_proc, in_len, reason != NULL ? reason : "?");
                    }
                    unixnu_diag_log(buf);
                }
                /* Never fall back to local AAAbsintheSigner (avoids poison X-MMe-Nas-E: -42184). */
                cb(sig, nil);
            }
        });
        return;
    }

    char ani_url[256];
    if (completion != nil && unixnu_read_anisette_url(ani_url, sizeof(ani_url))) {
        void (^cb)(NSData *, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            cb(nil, nil);
        });
        return;
    }
    if (orig_fn != NULL) orig_fn(self, _cmd, data, completion);
}

static void (*orig_aa_absinthe_flow)(id, SEL, id, id, void (^)(NSDictionary *, NSError *));
static void
hook_aa_absinthe_flow(id self, SEL _cmd, id data, id flowID, void (^completion)(NSDictionary *, NSError *))
{
    void (*fn)(id, SEL, id, id, void (^)(NSDictionary *, NSError *)) =
        __atomic_load_n(&orig_aa_absinthe_flow, __ATOMIC_ACQUIRE);
    struct unixnu_nac_conf conf;
    unixnu_nac_read_conf(&conf);
    if (conf.enabled && fn != NULL) {
        if (completion != nil) {
            void (^cb)(NSDictionary *, NSError *) = [completion copy];
            fn(self, _cmd, data, flowID, ^(NSDictionary *hdrs, NSError *err) {
                if (__atomic_fetch_add(&g_nac_diag_log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
                    NSString *ks = unixnu_sorted_keys_summary(hdrs);
                    char buf[220];
                    snprintf(buf, sizeof(buf), "AAAbsinthe[%s] flow hdr_keys=[%s] err=%ld",
                             g_proc, ks.UTF8String ?: "-", err ? (long)err.code : 0L);
                    unixnu_diag_log(buf);
                }
                cb(hdrs, err);
            });
            return;
        }
        fn(self, _cmd, data, flowID, completion);
        return;
    }
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(NSDictionary *, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            cb(nil, nil);
        });
        return;
    }
    if (fn != NULL) fn(self, _cmd, data, flowID, completion);
}

static void (*orig_aa_absinthe_noflow)(id, SEL, id, void (^)(NSDictionary *, NSError *));
static void
hook_aa_absinthe_noflow(id self, SEL _cmd, id data, void (^completion)(NSDictionary *, NSError *))
{
    void (*fn)(id, SEL, id, void (^)(NSDictionary *, NSError *)) =
        __atomic_load_n(&orig_aa_absinthe_noflow, __ATOMIC_ACQUIRE);
    struct unixnu_nac_conf conf;
    unixnu_nac_read_conf(&conf);
    if (conf.enabled && fn != NULL) {
        if (completion != nil) {
            void (^cb)(NSDictionary *, NSError *) = [completion copy];
            fn(self, _cmd, data, ^(NSDictionary *hdrs, NSError *err) {
                if (__atomic_fetch_add(&g_nac_diag_log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
                    NSString *ks = unixnu_sorted_keys_summary(hdrs);
                    char buf[220];
                    snprintf(buf, sizeof(buf), "AAAbsinthe[%s] noflow hdr_keys=[%s] err=%ld",
                             g_proc, ks.UTF8String ?: "-", err ? (long)err.code : 0L);
                    unixnu_diag_log(buf);
                }
                cb(hdrs, err);
            });
            return;
        }
        fn(self, _cmd, data, completion);
        return;
    }
    char url[256];
    if (completion != nil && unixnu_read_anisette_url(url, sizeof(url))) {
        void (^cb)(NSDictionary *, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            cb(nil, nil);
        });
        return;
    }
    if (fn != NULL) fn(self, _cmd, data, completion);
}

static void (*orig_aa_login_acct_parse)(id, SEL, NSInteger, id);
static void
hook_aa_login_acct_parse(id self, SEL _cmd, NSInteger httpStatus, id responseBody)
{
    void (*fn)(id, SEL, NSInteger, id) = __atomic_load_n(&orig_aa_login_acct_parse, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd, httpStatus, responseBody);
    if (!unixnu_proc_wants_nac_hooks() || self == nil) return;

    const char *reason_hdr = "-";
    char reason_buf[40] = "-";
    NSString *path = @"-";
    SEL hrSel = sel_registerName("httpResponse");
    if ([self respondsToSelector:hrSel]) {
        id hr = ((id (*)(id, SEL))objc_msgSend)(self, hrSel);
        if ([hr isKindOfClass:[NSHTTPURLResponse class]]) {
            NSHTTPURLResponse *h = (NSHTTPURLResponse *)hr;
            if (h.URL.path.length > 0) path = h.URL.path;
            for (id k in h.allHeaderFields) {
                if ([k isKindOfClass:[NSString class]] &&
                    [(NSString *)k caseInsensitiveCompare:@"x-apple-reason-code"] == NSOrderedSame) {
                    NSString *rv = [h.allHeaderFields[k] description];
                    if (rv.length > 0 && rv.length < sizeof(reason_buf)) {
                        strlcpy(reason_buf, rv.UTF8String ?: "-", sizeof(reason_buf));
                        reason_hdr = reason_buf;
                    }
                    break;
                }
            }
        }
    }
    long plist_st = -9999L;
    if ([responseBody isKindOfClass:[NSDictionary class]]) {
        NSDictionary *rb = (NSDictionary *)responseBody;
        id stObj = rb[@"status"] ?: rb[@"errorCode"] ?: rb[@"error"];
        if ([stObj respondsToSelector:@selector(integerValue)]) {
            plist_st = (long)[stObj integerValue];
        }
    }
    struct unixnu_nac_conf conf;
    unixnu_nac_read_conf(&conf);
    char buf[240];
    snprintf(buf, sizeof(buf), "AALoginResp[%s] http=%ld path=%s plist=%ld reason=%s bridge=%d",
             g_proc, (long)httpStatus, path.UTF8String ?: "-", plist_st, reason_hdr, conf.enabled ? 1 : 0);
    unixnu_diag_log(buf);
}

static id
unixnu_align_aa_url_request_obj(id reqObj, bool include_aa_md)
{
    if (reqObj == nil || ![reqObj isKindOfClass:[NSURLRequest class]]) {
        return reqObj;
    }
    NSURL *url = ((NSURLRequest *)reqObj).URL;
    if (!unixnu_is_icloud_https_url(url)) {
        return reqObj;
    }
    NSMutableURLRequest *mreq = [reqObj isKindOfClass:[NSMutableURLRequest class]]
        ? (NSMutableURLRequest *)reqObj
        : [(NSURLRequest *)reqObj mutableCopy];
    if (mreq == nil) {
        return reqObj;
    }
    unixnu_apply_gsa_identity_to_request(mreq, false);
    if (include_aa_md) {
        NSDictionary *hdrs = unixnu_fetch_anisette_headers();
        NSString *mid = hdrs[@"X-Apple-I-MD-M"];
        NSString *otp = hdrs[@"X-Apple-I-MD"];
        if ([mid isKindOfClass:[NSString class]] && mid.length > 0 &&
            [otp isKindOfClass:[NSString class]] && otp.length > 0) {
            [mreq setValue:otp forHTTPHeaderField:@"X-Apple-MD"];
            [mreq setValue:mid forHTTPHeaderField:@"X-Apple-MD-M"];
        }
    }
    return mreq;
}

static id (*orig_aa_base_req)(id, SEL);
static id
hook_aa_base_req(id self, SEL _cmd)
{
    id (*fn)(id, SEL) = __atomic_load_n(&orig_aa_base_req, __ATOMIC_ACQUIRE);
    id reqObj = fn != NULL ? fn(self, _cmd) : nil;
    return unixnu_align_aa_url_request_obj(reqObj, false);
}

static id (*orig_aa_login_delegates_req)(id, SEL);
static id
hook_aa_login_delegates_req(id self, SEL _cmd)
{
    id (*fn)(id, SEL) = __atomic_load_n(&orig_aa_login_delegates_req, __ATOMIC_ACQUIRE);
    id reqObj = fn != NULL ? fn(self, _cmd) : nil;
    return unixnu_align_aa_url_request_obj(reqObj, true);
}

static id (*orig_aa_login_acct_req)(id, SEL);
static id
hook_aa_login_acct_req(id self, SEL _cmd)
{
    id (*fn)(id, SEL) = __atomic_load_n(&orig_aa_login_acct_req, __ATOMIC_ACQUIRE);
    id reqObj = fn != NULL ? fn(self, _cmd) : nil;
    return unixnu_align_aa_url_request_obj(reqObj, true);
}

static void (*orig_aa_ctx_appleid_hdrs)(id, SEL, id, id, id, void (^)(BOOL, NSDictionary *));
static void
hook_aa_ctx_appleid_hdrs(id self, SEL _cmd, id session, id task, id response,
                         void (^completionHandler)(BOOL, NSDictionary *))
{
    void (*fn)(id, SEL, id, id, id, void (^)(BOOL, NSDictionary *)) =
        __atomic_load_n(&orig_aa_ctx_appleid_hdrs, __ATOMIC_ACQUIRE);
    if (fn == NULL) {
        if (completionHandler != nil) completionHandler(NO, nil);
        return;
    }
    NSURL *taskUrl = nil;
    if (completionHandler != nil && task != nil && !g_disabled) {
        id req = nil;
        if ([task respondsToSelector:@selector(currentRequest)]) {
            req = ((id (*)(id, SEL))objc_msgSend)(task, @selector(currentRequest));
        }
        if (req == nil && [task respondsToSelector:@selector(originalRequest)]) {
            req = ((id (*)(id, SEL))objc_msgSend)(task, @selector(originalRequest));
        }
        if ([req isKindOfClass:[NSURLRequest class]]) {
            taskUrl = ((NSURLRequest *)req).URL;
        }
    }
    if (!unixnu_is_icloud_https_url(taskUrl)) {
        fn(self, _cmd, session, task, response, completionHandler);
        return;
    }
    void (^cb)(BOOL, NSDictionary *) = [completionHandler copy];
    fn(self, _cmd, session, task, response, ^(BOOL shouldRetry, NSDictionary *hdrsIn) {
        if (shouldRetry) {
            NSDictionary *ani = unixnu_fetch_anisette_headers();
            NSString *gsaCi = ani[@"X-UniXNU-GSA-Client-Info"] ?: ani[@"X-MMe-Client-Info"];
            NSString *gsaDevId = ani[@"X-UniXNU-GSA-Device-Id"] ?: ani[@"X-Mme-Device-Id"];
            NSString *gsaLu = ani[@"X-Apple-I-MD-LU"];
            if ([gsaCi isKindOfClass:[NSString class]] && gsaCi.length > 0 &&
                [gsaDevId isKindOfClass:[NSString class]] && gsaDevId.length > 0) {
                NSMutableDictionary *m = [hdrsIn isKindOfClass:[NSDictionary class]]
                    ? [hdrsIn mutableCopy]
                    : [NSMutableDictionary dictionaryWithCapacity:8];
                unixnu_dict_set_ci(m, @"X-MMe-Client-Info", gsaCi);
                unixnu_dict_set_ci(m, @"X-Mme-Device-Id", gsaDevId);
                unixnu_dict_set_ci(m, @"Device-UDID", gsaDevId);
                unixnu_dict_set_ci(m, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
                unixnu_dict_set_ci(m, @"X-Apple-Device-Id", gsaDevId);
                if ([gsaLu isKindOfClass:[NSString class]] && gsaLu.length > 0) {
                    unixnu_dict_set_ci(m, @"X-Apple-I-MD-LU", gsaLu);
                }
                cb(shouldRetry, [m copy]);
                return;
            }
        }
        cb(shouldRetry, hdrsIn);
    });
}

static void
install_auth_hooks(void)
{
    /* AKNativeAnisetteService */
    (void)unixnu_swizzle_method("AKNativeAnisetteService",
                                "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:",
                                false, (IMP)hook_nat_fetch_anisette, (IMP *)&orig_nat_fetch_anisette);
    (void)unixnu_swizzle_method("AKNativeAnisetteService", "provisionAnisetteWithCompletion:",
                                false, (IMP)hook_nat_prov, (IMP *)&orig_nat_prov);
    (void)unixnu_swizzle_method("AKNativeAnisetteService", "syncAnisetteWithSIMData:completion:",
                                false, (IMP)hook_nat_sync, (IMP *)&orig_nat_sync);
    (void)unixnu_swizzle_method("AKNativeAnisetteService", "eraseAnisetteWithCompletion:",
                                false, (IMP)hook_nat_erase, (IMP *)&orig_nat_erase);
    (void)unixnu_swizzle_method("AKNativeAnisetteService", "_isProcessExemptedFromVMBAA",
                                false, (IMP)hook_nat_vm_baa_exempt, (IMP *)&orig_nat_vm_baa_exempt);

    /* BAA exemption */
    (void)unixnu_swizzle_method("AKDevice", "isStrongDeviceIdentitySupported",
                                false, (IMP)hook_ak_device_strong_id, (IMP *)&orig_ak_device_strong_id);
    (void)unixnu_swizzle_method("AKStrongDeviceIdentitySigner",
                                "_shouldExcludeBAAForProcessName:requestHostName:completion:",
                                false, (IMP)hook_ak_should_exclude_baa, (IMP *)&orig_ak_should_exclude_baa);

    /* AKAnisetteProvisioningService (akd XPC delegate) */
    (void)unixnu_swizzle_method("AKAnisetteProvisioningService",
                                "fetchAnisetteDataForContext:provisionIfNecessary:withCompletion:",
                                false, (IMP)hook_svc_fetch, (IMP *)&orig_svc_fetch);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningService",
                                "fetchAnisetteDataAndProvisionIfNecessary:device:completion:",
                                false, (IMP)hook_svc_fetch_dev, (IMP *)&orig_svc_fetch_dev);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningService",
                                "_fetchAnisetteDataAndProvisionIfNecessary:device:completion:",
                                false, (IMP)hook_svc_fetch_dev_priv, (IMP *)&orig_svc_fetch_dev_priv);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningService",
                                "anisetteDataForDevice:provisionIfNecessary:",
                                false, (IMP)hook_svc_data_dev_prov, (IMP *)&orig_svc_data_dev_prov);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningService",
                                "provisionAnisetteForContext:withCompletion:",
                                false, (IMP)hook_svc_prov_ctx, (IMP *)&orig_svc_prov_ctx);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningService",
                                "provisionAnisetteForDevice:completion:",
                                false, (IMP)hook_svc_prov_dev, (IMP *)&orig_svc_prov_dev);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningService",
                                "syncAnisetteForContext:withSIMData:completion:",
                                false, (IMP)hook_svc_sync_ctx, (IMP *)&orig_svc_sync_ctx);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningService",
                                "syncAnisetteWithSIMData:device:completion:",
                                false, (IMP)hook_svc_sync_dev, (IMP *)&orig_svc_sync_dev);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningService",
                                "eraseAnisetteForDevice:completion:",
                                false, (IMP)hook_svc_erase_dev, (IMP *)&orig_svc_erase_dev);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningService",
                                "resetDeviceIdentityWithCompletion:",
                                false, (IMP)hook_svc_reset_id, (IMP *)&orig_svc_reset_id);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningService",
                                "setTimeAdjustmentWithServerTime:completion:",
                                false, (IMP)hook_svc_set_time_adj, (IMP *)&orig_svc_set_time_adj);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningService",
                                "refreshBAADeviceTokenWithCompletion:",
                                false, (IMP)hook_svc_refresh_baa, (IMP *)&orig_svc_refresh_baa);

    /* AKAnisetteProvisioningController (client-side AuthKit) */
    (void)unixnu_swizzle_method("AKAnisetteProvisioningController", "anisetteDataWithError:",
                                false, (IMP)hook_apc_data_err, (IMP *)&orig_apc_data_err);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningController", "anisetteDataWithCompletion:",
                                false, (IMP)hook_apc_data_comp, (IMP *)&orig_apc_data_comp);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningController", "anisetteDataForURLRequest:error:",
                                false, (IMP)hook_apc_req_err, (IMP *)&orig_apc_req_err);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningController", "anisetteDataForURLRequest:completion:",
                                false, (IMP)hook_apc_req_comp, (IMP *)&orig_apc_req_comp);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningController",
                                "fetchAnisetteDataAndProvisionIfNecessary:error:",
                                false, (IMP)hook_apc_fetch_err, (IMP *)&orig_apc_fetch_err);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningController",
                                "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:",
                                false, (IMP)hook_apc_fetch_comp, (IMP *)&orig_apc_fetch_comp);
    (void)unixnu_swizzle_method("AKAnisetteProvisioningController",
                                "setTimeAdjustmentWithServerTime:completion:",
                                false, (IMP)hook_apc_set_time_adj, (IMP *)&orig_apc_set_time_adj);

    /* AKAppleIDPushHelperService (APNs token fast-nil, cmd=100 guard, optional token file) */
    if (g_is_akd) {
        /* iPadOS 27 (24A446) SignAndAttestation traffic-queue paths call ADIGetIDMSRouting directly. */
        (void)unixnu_swizzle_method("AKNativeAnisetteService",
                                    "_tq_anisetteDataWithRoutingInfoForLastKnownDSIDWithError:",
                                    false, (IMP)hook_nat_tq_data_rinfo_err, (IMP *)&orig_nat_tq_data_rinfo_err);
        (void)unixnu_swizzle_method("AKNativeAnisetteService",
                                    "_tq_anisetteDataForDSID:withError:",
                                    false, (IMP)hook_nat_tq_data_dsid_err, (IMP *)&orig_nat_tq_data_dsid_err);
        (void)unixnu_swizzle_method("AKNativeAnisetteService",
                                    "_tq_syncAnisetteWithSIMData:completion:",
                                    false, (IMP)hook_nat_tq_sync, (IMP *)&orig_nat_tq_sync);
        (void)unixnu_swizzle_method("AKAppleIDPushHelperService", "_publicAPSToken",
                                    false, (IMP)hook_ak_public_aps_token, (IMP *)&orig_ak_public_aps_token);
        (void)unixnu_swizzle_method("AKAppleIDPushHelperService", "_shouldProcessPushMessage:withAccount:",
                                    false, (IMP)hook_ak_should_process_push, (IMP *)&orig_ak_should_process_push);
        (void)unixnu_swizzle_method("AIASSession",
                                    "requestWithURL:data:clientInfo:proxiedClientInfo:companionClientInfo:"
                                    "appleITeamId:appleIClientId:additionalHeaders:",
                                    false, (IMP)hook_aias_request_with_url, (IMP *)&orig_aias_req_with_url);
        (void)unixnu_swizzle_method("AIASSession",
                                    "URLSession:dataTask:didReceiveData:",
                                    false, (IMP)hook_aias_did_recv_data, (IMP *)&orig_aias_did_recv_data);
        (void)unixnu_swizzle_method("AIASSession",
                                    "URLSession:task:didCompleteWithError:",
                                    false, (IMP)hook_aias_did_complete, (IMP *)&orig_aias_did_complete);
    }
    (void)unixnu_swizzle_method("AKAppleIDPushHelperService", "publicAPSTokenString",
                                false, (IMP)hook_ak_public_aps_token_string,
                                (IMP *)&orig_ak_public_aps_token_string);

    /* AuthKit + AppleAccount request alignment (strictly GSA & *.icloud.com) */
    (void)unixnu_swizzle_method("AKAppleIDServerResourceLoadDelegate", "signRequest:",
                                false, (IMP)hook_ak_sign_request, (IMP *)&orig_ak_sign_request);
    (void)unixnu_swizzle_method("NSMutableURLRequest", "ak_addAnisetteHeaders",
                                false, (IMP)hook_ak_add_ani_hdrs, (IMP *)&orig_ak_add_ani_hdrs);
    (void)unixnu_swizzle_method("NSMutableURLRequest", "ak_addClientInfoHeader",
                                false, (IMP)hook_ak_add_client_info_hdr, (IMP *)&orig_ak_add_client_info_hdr);
    (void)unixnu_swizzle_method("NSMutableURLRequest", "ak_addDeviceUDIDHeader",
                                false, (IMP)hook_ak_add_dev_udid_hdr, (IMP *)&orig_ak_add_dev_udid_hdr);
    (void)unixnu_swizzle_method("NSMutableURLRequest", "ak_addProvisioningUDIDHeader",
                                false, (IMP)hook_ak_add_prov_udid_hdr, (IMP *)&orig_ak_add_prov_udid_hdr);
    (void)unixnu_swizzle_method("NSMutableURLRequest", "aa_addDeviceIDHeader",
                                false, (IMP)hook_aa_add_devid_hdr, (IMP *)&orig_aa_add_devid_hdr);
    (void)unixnu_swizzle_method("AADeviceProvisioningSession", "deviceProvisioningInfo",
                                false, (IMP)hook_aa_dev_prov_info, (IMP *)&orig_aa_dev_prov_info);
    (void)unixnu_swizzle_method("AAAbsintheSigner", "signatureForData:completion:",
                                false, (IMP)hook_aa_absinthe_signer_sig, (IMP *)&orig_aa_absinthe_signer_sig);
    (void)unixnu_swizzle_method("AALoginAccountResponse", "_parseResponse:responseBody:",
                                false, (IMP)hook_aa_login_acct_parse, (IMP *)&orig_aa_login_acct_parse);
    (void)unixnu_swizzle_method("AAURLSessionContext",
                                "_additionalAbsintheHeadersForData:withFlowID:completion:",
                                false, (IMP)hook_aa_absinthe_flow, (IMP *)&orig_aa_absinthe_flow);
    (void)unixnu_swizzle_method("AAURLSessionContext",
                                "_additionalAbsintheHeadersForData:completion:",
                                false, (IMP)hook_aa_absinthe_noflow, (IMP *)&orig_aa_absinthe_noflow);
    (void)unixnu_swizzle_method("AARequest", "urlRequest",
                                false, (IMP)hook_aa_base_req, (IMP *)&orig_aa_base_req);
    (void)unixnu_swizzle_method("AALoginDelegatesRequest", "urlRequest",
                                false, (IMP)hook_aa_login_delegates_req, (IMP *)&orig_aa_login_delegates_req);
    (void)unixnu_swizzle_method("AALoginAccountRequest", "urlRequest",
                                false, (IMP)hook_aa_login_acct_req, (IMP *)&orig_aa_login_acct_req);
    (void)unixnu_swizzle_method("AAURLSessionContext",
                                "URLSession:task:getAppleIDHeadersForResponse:completionHandler:",
                                false, (IMP)hook_aa_ctx_appleid_hdrs, (IMP *)&orig_aa_ctx_appleid_hdrs);
}

/* ============================================================================
 * Module 4: cdpd Non-SEP Interactive CDP/Octagon Guard (strictly cdpd)
 * ============================================================================ */

static bool
unixnu_cdpd_guard_enabled(void)
{
    if (g_disabled) {
        return false;
    }
    int fd = unixnu_open_retry(UNIXNU_AUTH_CDPD_GUARD_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return true;
    }
    char raw[16];
    ssize_t n = read(fd, raw, sizeof(raw) - 1u);
    close(fd);
    if (n <= 0) {
        return true;
    }
    raw[n] = '\0';
    return raw[0] != '0';
}

static void (*orig_cdpd_handle_state)(id, SEL, id, id, void (^)(BOOL, BOOL, NSError *));
static void
hook_cdpd_handle_state(id self, SEL _cmd, id ctx, id uiProvider, void (^completion)(BOOL, BOOL, NSError *))
{
    if (g_is_cdpd && uiProvider != nil && unixnu_cdpd_guard_enabled()) {
        if (completion != nil) {
            void (^cb)(BOOL, BOOL, NSError *) = [completion copy];
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                cb(YES, NO, nil);
            });
        }
        return;
    }
    void (*fn)(id, SEL, id, id, void (^)(BOOL, BOOL, NSError *)) =
        __atomic_load_n(&orig_cdpd_handle_state, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd, ctx, uiProvider, completion);
}

static void (*orig_cdpd_repair_cdp)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_cdpd_repair_cdp(id self, SEL _cmd, id ctx, id uiProvider, void (^completion)(BOOL, NSError *))
{
    if (g_is_cdpd && uiProvider != nil && unixnu_cdpd_guard_enabled()) {
        if (completion != nil) {
            void (^cb)(BOOL, NSError *) = [completion copy];
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                cb(YES, nil);
            });
        }
        return;
    }
    void (*fn)(id, SEL, id, id, void (^)(BOOL, NSError *)) =
        __atomic_load_n(&orig_cdpd_repair_cdp, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd, ctx, uiProvider, completion);
}

static void (*orig_cdpd_repair_pdp)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_cdpd_repair_pdp(id self, SEL _cmd, id ctx, id uiProvider, void (^completion)(BOOL, NSError *))
{
    if (g_is_cdpd && uiProvider != nil && unixnu_cdpd_guard_enabled()) {
        if (completion != nil) {
            void (^cb)(BOOL, NSError *) = [completion copy];
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                cb(YES, nil);
            });
        }
        return;
    }
    void (*fn)(id, SEL, id, id, void (^)(BOOL, NSError *)) =
        __atomic_load_n(&orig_cdpd_repair_pdp, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd, ctx, uiProvider, completion);
}

static void (*orig_cdpd_should_repair)(id, SEL, id, BOOL, void (^)(BOOL, NSError *));
static void
hook_cdpd_should_repair(id self, SEL _cmd, id ctx, BOOL forceFetch, void (^completion)(BOOL, NSError *))
{
    if (g_is_cdpd && unixnu_cdpd_guard_enabled()) {
        if (completion != nil) {
            void (^cb)(BOOL, NSError *) = [completion copy];
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                cb(NO, nil);
            });
        }
        return;
    }
    void (*fn)(id, SEL, id, BOOL, void (^)(BOOL, NSError *)) =
        __atomic_load_n(&orig_cdpd_should_repair, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd, ctx, forceFetch, completion);
}

static void (*orig_cdpd_should_auth_repair)(id, SEL, id, BOOL, void (^)(BOOL, NSError *));
static void
hook_cdpd_should_auth_repair(id self, SEL _cmd, id ctx, BOOL forceFetch, void (^completion)(BOOL, NSError *))
{
    if (g_is_cdpd && unixnu_cdpd_guard_enabled()) {
        if (completion != nil) {
            void (^cb)(BOOL, NSError *) = [completion copy];
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                cb(NO, nil);
            });
        }
        return;
    }
    void (*fn)(id, SEL, id, BOOL, void (^)(BOOL, NSError *)) =
        __atomic_load_n(&orig_cdpd_should_auth_repair, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd, ctx, forceFetch, completion);
}

static void (*orig_cdpd_should_silent_escrow)(id, SEL, id, BOOL, void (^)(BOOL, NSError *));
static void
hook_cdpd_should_silent_escrow(id self, SEL _cmd, id ctx, BOOL usingCache, void (^completion)(BOOL, NSError *))
{
    if (g_is_cdpd && unixnu_cdpd_guard_enabled()) {
        if (completion != nil) {
            void (^cb)(BOOL, NSError *) = [completion copy];
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                cb(NO, nil);
            });
        }
        return;
    }
    void (*fn)(id, SEL, id, BOOL, void (^)(BOOL, NSError *)) =
        __atomic_load_n(&orig_cdpd_should_silent_escrow, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd, ctx, usingCache, completion);
}

static void (*orig_cdpd_post_followup)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_cdpd_post_followup(id self, SEL _cmd, id fctx, void (^completion)(BOOL, NSError *))
{
    if (g_is_cdpd && unixnu_cdpd_guard_enabled()) {
        if (completion != nil) {
            void (^cb)(BOOL, NSError *) = [completion copy];
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                cb(YES, nil);
            });
        }
        return;
    }
    void (*fn)(id, SEL, id, void (^)(BOOL, NSError *)) =
        __atomic_load_n(&orig_cdpd_post_followup, __ATOMIC_ACQUIRE);
    if (fn != NULL) fn(self, _cmd, fctx, completion);
}

static BOOL (*orig_cdpd_allow_enroll)(id, SEL);
static BOOL
hook_cdpd_allow_enroll(id self, SEL _cmd)
{
    if (g_is_cdpd && unixnu_cdpd_guard_enabled()) {
        return NO;
    }
    BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_cdpd_allow_enroll, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd) : NO;
}

static void
install_cdpd_hooks(void)
{
    (void)unixnu_swizzle_method("CDPDClientHandler",
                                "handleCloudDataProtectionStateWithContext:uiProvider:completion:",
                                false, (IMP)hook_cdpd_handle_state, (IMP *)&orig_cdpd_handle_state);
    (void)unixnu_swizzle_method("CDPDClientHandler",
                                "repairCloudDataProtectionStateWithContext:uiProvider:completion:",
                                false, (IMP)hook_cdpd_repair_cdp, (IMP *)&orig_cdpd_repair_cdp);
    (void)unixnu_swizzle_method("CDPDClientHandler",
                                "repairPDPStateWithContext:uiProvider:completion:",
                                false, (IMP)hook_cdpd_repair_pdp, (IMP *)&orig_cdpd_repair_pdp);
    (void)unixnu_swizzle_method("CDPDClientHandler",
                                "shouldPerformRepairForContext:forceFetch:completion:",
                                false, (IMP)hook_cdpd_should_repair, (IMP *)&orig_cdpd_should_repair);
    (void)unixnu_swizzle_method("CDPDClientHandler",
                                "shouldPerformAuthenticatedRepairForContext:forceFetch:completion:",
                                false, (IMP)hook_cdpd_should_auth_repair, (IMP *)&orig_cdpd_should_auth_repair);
    (void)unixnu_swizzle_method("CDPDClientHandler",
                                "shouldPerformSilentEscrowRecordRepairForContext:usingCache:completion:",
                                false, (IMP)hook_cdpd_should_silent_escrow, (IMP *)&orig_cdpd_should_silent_escrow);
    (void)unixnu_swizzle_method("CDPDClientHandler",
                                "postFollowUpWithContext:completion:",
                                false, (IMP)hook_cdpd_post_followup, (IMP *)&orig_cdpd_post_followup);
    (void)unixnu_swizzle_method("CDPDStateMachine", "shouldAllowEnrollment",
                                false, (IMP)hook_cdpd_allow_enroll, (IMP *)&orig_cdpd_allow_enroll);
}

/* ============================================================================
 * Module 5: cloudd Personal Persona, *.icloud.com C2 Alignment & HTTP/3 Guard
 * ============================================================================ */

static NSString *
unixnu_normalize_persona_id(NSString *val)
{
    if (val != nil && [val caseInsensitiveCompare:@UNIXNU_LEGACY_SYNTH_PERSONA] == NSOrderedSame) {
        return @UNIXNU_PERSONAL_PERSONA_FALLBACK;
    }
    return val;
}

static NSString *(*orig_ckpersona_identifier)(id, SEL);
static NSString *
hook_ckpersona_identifier(id self, SEL _cmd)
{
    NSString *(*fn)(id, SEL) = __atomic_load_n(&orig_ckpersona_identifier, __ATOMIC_ACQUIRE);
    NSString *val = fn != NULL ? fn(self, _cmd) : nil;
    return unixnu_normalize_persona_id(val);
}

static id (*orig_ckp_with_id_err)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_ckp_with_id_err(id self, SEL _cmd, id ident, NSError *__autoreleasing *err)
{
    id (*fn)(id, SEL, id, NSError *__autoreleasing *) = __atomic_load_n(&orig_ckp_with_id_err, __ATOMIC_ACQUIRE);
    id useIdent = [ident isKindOfClass:[NSString class]] ? unixnu_normalize_persona_id((NSString *)ident) : ident;
    return fn != NULL ? fn(self, _cmd, useIdent, err) : nil;
}

static id (*orig_um_attr_for_str)(id, SEL, id);
static id
hook_um_attr_for_str(id self, SEL _cmd, id ident)
{
    id (*fn)(id, SEL, id) = __atomic_load_n(&orig_um_attr_for_str, __ATOMIC_ACQUIRE);
    id useIdent = [ident isKindOfClass:[NSString class]] ? unixnu_normalize_persona_id((NSString *)ident) : ident;
    return fn != NULL ? fn(self, _cmd, useIdent) : nil;
}

static id (*orig_um_attr_for_str_err)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_um_attr_for_str_err(id self, SEL _cmd, id ident, NSError *__autoreleasing *err)
{
    id (*fn)(id, SEL, id, NSError *__autoreleasing *) =
        __atomic_load_n(&orig_um_attr_for_str_err, __ATOMIC_ACQUIRE);
    id useIdent = [ident isKindOfClass:[NSString class]] ? unixnu_normalize_persona_id((NSString *)ident) : ident;
    return fn != NULL ? fn(self, _cmd, useIdent, err) : nil;
}

static id (*orig_c2_copy_decorate_req)(id, SEL, id);
static id
hook_c2_copy_decorate_req(id self, SEL _cmd, id req)
{
    id (*fn)(id, SEL, id) = __atomic_load_n(&orig_c2_copy_decorate_req, __ATOMIC_ACQUIRE);
    id decorated = fn != NULL ? fn(self, _cmd, req) : nil;
    if (g_is_cloudd && !g_disabled && decorated != nil && [decorated isKindOfClass:[NSURLRequest class]]) {
        NSURLRequest *ureq = (NSURLRequest *)decorated;
        NSURL *url = ureq.URL;
        if (unixnu_is_icloud_https_url(url) && [decorated isKindOfClass:[NSMutableURLRequest class]]) {
            NSDictionary *ani = unixnu_fetch_anisette_headers();
            NSString *gsaCi = ani[@"X-UniXNU-GSA-Client-Info"] ?: ani[@"X-MMe-Client-Info"];
            NSString *gsaDevId = ani[@"X-UniXNU-GSA-Device-Id"] ?: ani[@"X-Mme-Device-Id"];
            if ([gsaCi isKindOfClass:[NSString class]] && gsaCi.length > 0 &&
                [gsaDevId isKindOfClass:[NSString class]] && gsaDevId.length > 0) {
                NSMutableURLRequest *mreq = (NSMutableURLRequest *)decorated;
                [mreq setValue:gsaCi forHTTPHeaderField:@"X-MMe-Client-Info"];
                if ([mreq valueForHTTPHeaderField:@"X-CloudKit-DeviceID"] != nil) {
                    [mreq setValue:gsaDevId forHTTPHeaderField:@"X-CloudKit-DeviceID"];
                }
                if ([mreq valueForHTTPHeaderField:@"X-Mme-Device-Id"] != nil) {
                    [mreq setValue:gsaDevId forHTTPHeaderField:@"X-Mme-Device-Id"];
                }
                if ([mreq valueForHTTPHeaderField:@"X-Apple-Device-Id"] != nil) {
                    [mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-Device-Id"];
                }
            }
        }
        if (unixnu_is_icloud_content_url(url)) {
            SEL setH3 = sel_registerName("setAssumesHTTP3Capable:");
            if ([decorated respondsToSelector:setH3]) {
                ((void (*)(id, SEL, BOOL))objc_msgSend)(decorated, setH3, NO);
            }
        }
    }
    return decorated;
}

static void (*orig_c2_set_http3)(id, SEL, BOOL);
static void
hook_c2_set_http3(id self, SEL _cmd, BOOL enabled)
{
    void (*fn)(id, SEL, BOOL) = __atomic_load_n(&orig_c2_set_http3, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, (g_is_cloudd && !g_disabled) ? NO : enabled);
    }
}

static void
install_cloudd_hooks(void)
{
    (void)unixnu_swizzle_method("CKPersona", "identifier", false,
                                (IMP)hook_ckpersona_identifier, (IMP *)&orig_ckpersona_identifier);
    (void)unixnu_swizzle_method("CKPersona", "personaWithIdentifier:error:", true,
                                (IMP)hook_ckp_with_id_err, (IMP *)&orig_ckp_with_id_err);
    (void)unixnu_swizzle_method("UMUserPersonaAttributes", "personaAttributesForPersonaUniqueString:", true,
                                (IMP)hook_um_attr_for_str, (IMP *)&orig_um_attr_for_str);
    (void)unixnu_swizzle_method("UMUserPersonaAttributes",
                                "personaAttributesForPersonaUniqueString:withError:", true,
                                (IMP)hook_um_attr_for_str_err, (IMP *)&orig_um_attr_for_str_err);
    (void)unixnu_swizzle_method("C2RequestOptions", "copyAndDecorateRequest:", false,
                                (IMP)hook_c2_copy_decorate_req, (IMP *)&orig_c2_copy_decorate_req);
    (void)unixnu_swizzle_method("C2RequestOptions", "set_allowsHTTP3:", false,
                                (IMP)hook_c2_set_http3, (IMP *)&orig_c2_set_http3);
}

/* ============================================================================
 * Module 6: apsd Default-On BAA Opt-Out & Standalone PKCS#12 Client Identity
 * ============================================================================ */

static pthread_mutex_t g_apsd_mu = PTHREAD_MUTEX_INITIALIZER;
static SecIdentityRef g_apsd_identity = NULL;
static int64_t g_apsd_last_attempt_ms = 0LL;

static BOOL (*orig_aps_baa_enabled)(id, SEL);
static BOOL (*orig_aps_use_multi)(id, SEL);
static BOOL (*orig_aps_dev_id_supported)(id, SEL);
static BOOL (*orig_aps_albert_supported)(id, SEL);
static void (*orig_aps_copy_identity)(id, SEL, SecIdentityRef *);
static BOOL (*orig_aps_underlying_changed)(id, SEL);

static void
unixnu_secure_zero(void *buf, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)buf;
    for (size_t i = 0u; i < len; i++) {
        p[i] = 0u;
    }
}

static bool
unixnu_read_private_file(const char *path, size_t min_len, size_t cap, uint8_t *buf, size_t *out_len)
{
    if (out_len != NULL) {
        *out_len = 0u;
    }
    int fd = unixnu_open_retry(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    /* Reject group-writable, world-readable, or world-writable private-key / passphrase files. */
    if ((st.st_mode & (S_IWGRP | S_IROTH | S_IWOTH)) != 0) {
        close(fd);
        return false;
    }
    if (st.st_size < (off_t)min_len || (size_t)st.st_size > cap) {
        close(fd);
        return false;
    }
    size_t target = (size_t)st.st_size;
    size_t off = 0u;
    while (off < target) {
        ssize_t r = read(fd, buf + off, target - off);
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r <= 0) {
            close(fd);
            return false;
        }
        off += (size_t)r;
    }
    close(fd);
    if (out_len != NULL) {
        *out_len = off;
    }
    return true;
}

static void
unixnu_apsd_load_p12_locked(void)
{
    static const char *const k_p12_paths[2] = {
        UNIXNU_AUTH_APNS_P12_PRIMARY,
        UNIXNU_AUTH_APNS_P12_FALLBACK,
    };
    static const char *const k_pass_paths[2] = {
        UNIXNU_AUTH_APNS_PASS_PRIMARY,
        UNIXNU_AUTH_APNS_PASS_FALLBACK,
    };
    uint8_t *p12_buf = (uint8_t *)malloc(UNIXNU_AUTH_APNS_P12_MAX_BYTES);
    if (p12_buf == NULL) {
        return;
    }
    size_t p12_len = 0u;
    int chosen = -1;
    for (int i = 0; i < 2; i++) {
        if (unixnu_read_private_file(k_p12_paths[i], UNIXNU_AUTH_APNS_P12_MIN_BYTES,
                                     UNIXNU_AUTH_APNS_P12_MAX_BYTES, p12_buf, &p12_len)) {
            chosen = i;
            break;
        }
    }
    if (chosen < 0) {
        unixnu_secure_zero(p12_buf, UNIXNU_AUTH_APNS_P12_MAX_BYTES);
        free(p12_buf);
        return;
    }

    char pass_buf[UNIXNU_AUTH_APNS_PASS_MAX_BYTES + 1u];
    memset(pass_buf, 0, sizeof(pass_buf));
    size_t pass_len = 0u;
    if (unixnu_read_private_file(k_pass_paths[chosen], 0u, UNIXNU_AUTH_APNS_PASS_MAX_BYTES,
                                 (uint8_t *)pass_buf, &pass_len)) {
        pass_buf[pass_len] = '\0';
        pass_buf[strcspn(pass_buf, "\r\n")] = '\0';
    }

    @autoreleasepool {
        NSData *p12Data = [NSData dataWithBytes:p12_buf length:p12_len];
        NSString *p12Pass = [NSString stringWithUTF8String:pass_buf] ?: @"";
        NSDictionary *opts = @{ (__bridge id)kSecImportExportPassphrase : p12Pass };
        CFArrayRef items = NULL;
        OSStatus st = SecPKCS12Import((__bridge CFDataRef)p12Data, (__bridge CFDictionaryRef)opts, &items);
        if (st == errSecSuccess && items != NULL) {
            CFIndex cnt = CFArrayGetCount(items);
            for (CFIndex i = 0; i < cnt; i++) {
                CFTypeRef elem = CFArrayGetValueAtIndex(items, i);
                if (elem == NULL || CFGetTypeID(elem) != CFDictionaryGetTypeID()) {
                    continue;
                }
                CFTypeRef val = CFDictionaryGetValue((CFDictionaryRef)elem, kSecImportItemIdentity);
                if (val == NULL || CFGetTypeID(val) != SecIdentityGetTypeID()) {
                    continue;
                }
                SecIdentityRef ident = (SecIdentityRef)val;
                SecCertificateRef cert = NULL;
                SecKeyRef pkey = NULL;
                OSStatus c_st = SecIdentityCopyCertificate(ident, &cert);
                OSStatus k_st = SecIdentityCopyPrivateKey(ident, &pkey);
                if (c_st == errSecSuccess && cert != NULL && k_st == errSecSuccess && pkey != NULL) {
                    g_apsd_identity = (SecIdentityRef)CFRetain(ident);
                    unixnu_log("unixnu_ios_auth[apsd]: loaded standalone P12 identity (%s)\n", k_p12_paths[chosen]);
                }
                if (cert != NULL) CFRelease(cert);
                if (pkey != NULL) CFRelease(pkey);
                if (g_apsd_identity != NULL) break;
            }
            CFRelease(items);
        }
    }

    unixnu_secure_zero(pass_buf, sizeof(pass_buf));
    unixnu_secure_zero(p12_buf, UNIXNU_AUTH_APNS_P12_MAX_BYTES);
    free(p12_buf);
}

static SecIdentityRef
unixnu_apsd_copy_identity(void)
{
    if (!g_is_apsd || g_disabled) {
        return NULL;
    }
    pthread_mutex_lock(&g_apsd_mu);
    if (g_apsd_identity != NULL) {
        SecIdentityRef out = (SecIdentityRef)CFRetain(g_apsd_identity);
        pthread_mutex_unlock(&g_apsd_mu);
        return out;
    }
    int64_t now = unixnu_monotonic_ms();
    if (g_apsd_last_attempt_ms == 0LL || (now - g_apsd_last_attempt_ms) >= UNIXNU_AUTH_RETRY_TTL_MS) {
        g_apsd_last_attempt_ms = now;
        unixnu_apsd_load_p12_locked();
    }
    SecIdentityRef out = g_apsd_identity != NULL ? (SecIdentityRef)CFRetain(g_apsd_identity) : NULL;
    pthread_mutex_unlock(&g_apsd_mu);
    return out;
}

static bool
unixnu_apsd_has_identity(void)
{
    SecIdentityRef ident = unixnu_apsd_copy_identity();
    if (ident != NULL) {
        CFRelease(ident);
        return true;
    }
    return false;
}

static BOOL
hook_aps_baa_enabled(id self, SEL _cmd)
{
    /* Default ON: non-SEP boards have no hardware BAA push identity; route apsd to Keychain/Albert/P12. */
    if (g_is_apsd && !g_disabled) return NO;
    BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_baa_enabled, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd) : NO;
}

static BOOL
hook_aps_use_multi(id self, SEL _cmd)
{
    if (g_is_apsd && !g_disabled) return NO;
    BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_use_multi, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd) : NO;
}

static BOOL
hook_aps_dev_id_supported(id self, SEL _cmd)
{
    if (g_is_apsd && !g_disabled) return NO;
    BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_dev_id_supported, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd) : NO;
}

static BOOL
hook_aps_albert_supported(id self, SEL _cmd)
{
    if (g_is_apsd && !g_disabled) return YES;
    BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_albert_supported, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd) : NO;
}

static void
hook_aps_copy_identity(id self, SEL _cmd, SecIdentityRef *outIdentity)
{
    SecIdentityRef ident = unixnu_apsd_copy_identity();
    if (ident != NULL) {
        if (outIdentity != NULL) {
            *outIdentity = ident;
        } else {
            CFRelease(ident);
        }
        return;
    }
    void (*fn)(id, SEL, SecIdentityRef *) = __atomic_load_n(&orig_aps_copy_identity, __ATOMIC_ACQUIRE);
    if (fn != NULL) {
        fn(self, _cmd, outIdentity);
    }
}

static BOOL
hook_aps_underlying_changed(id self, SEL _cmd)
{
    if (unixnu_apsd_has_identity()) return NO;
    BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_underlying_changed, __ATOMIC_ACQUIRE);
    return fn != NULL ? fn(self, _cmd) : NO;
}

static void
install_apsd_hooks(void)
{
    (void)unixnu_swizzle_method("APSIdentityUtilities", "baaPushIdentityEnabled", false,
                                (IMP)hook_aps_baa_enabled, (IMP *)&orig_aps_baa_enabled);
    (void)unixnu_swizzle_method("APSIdentityUtilities", "useMultiIdentityProvider", false,
                                (IMP)hook_aps_use_multi, (IMP *)&orig_aps_use_multi);
    (void)unixnu_swizzle_method("APSIdentityUtilities", "deviceIdentitySupported", false,
                                (IMP)hook_aps_dev_id_supported, (IMP *)&orig_aps_dev_id_supported);
    (void)unixnu_swizzle_method("APSIdentityUtilities", "albertIdentitySupported", false,
                                (IMP)hook_aps_albert_supported, (IMP *)&orig_aps_albert_supported);
    (void)unixnu_swizzle_method("APSKeychainClientIdentityProvider", "_copyClientIdentityFromKeychain:", false,
                                (IMP)hook_aps_copy_identity, (IMP *)&orig_aps_copy_identity);
    (void)unixnu_swizzle_method("APSKeychainClientIdentityProvider", "hasUnderlyingIdentityChanged", false,
                                (IMP)hook_aps_underlying_changed, (IMP *)&orig_aps_underlying_changed);
}

/* ============================================================================
 * Entrypoint & Lazy Framework Image Hook
 * ============================================================================ */

static pthread_mutex_t g_hook_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_in_add_image = 0;

/* ============================================================================
 * Module 7: accountsd Store / AMS Auth Compatibility (Mescal 8099, Anisette
 *           type=1 MD & type=2 AMD, Reverse Push off, auth/v1/native rewrite)
 *
 * Strictly scoped to g_is_accountsd so App Store / appstored login verification
 * (AMSVerifyCredentialsTask -> POST https://auth.itunes.apple.com/auth/v1/native)
 * has the exact same hooks inside accountsd that inject_store26.m provides.
 * ============================================================================ */

#define UNIXNU_ACD_SAPD_SIGN_URL "http://127.0.0.1:8099/sign"

static pthread_mutex_t g_acd_http_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_acd_sapd_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_acd_sapd_cb_until_ms = 0LL;
static int64_t g_acd_sapd_cb_backoff_ms = 2000LL;
static pthread_mutex_t g_acd_fp_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_acd_fp_cb_until_ms = 0LL;
static int64_t g_acd_fp_cb_backoff_ms = 15000LL;
static pthread_mutex_t g_acd_ani_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_acd_ani_cb_until_ms = 0LL;
static int64_t g_acd_ani_cb_backoff_ms = 2000LL;
static pthread_mutex_t g_acd_reprov_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_acd_last_reprov[4] = { 0, 0, 0, 0 };

static _Thread_local int t_in_acd_sapd = 0;
static _Thread_local int t_in_acd_ani = 0;
static _Thread_local int t_in_acd_bundle_rehook = 0;
static uint32_t g_acd_late_image_epoch = 0u;
static uint32_t g_acd_mescal_log_cnt = 0u;
static uint32_t g_acd_ani_log_cnt = 0u;
static uint32_t g_acd_auth_log_cnt = 0u;
static const void *kUnixnuAcdFpStubKey = &kUnixnuAcdFpStubKey;

static bool
unixnu_acd_cb_open(pthread_mutex_t *mu, int64_t *until_ms)
{
    int64_t now = unixnu_monotonic_ms();
    pthread_mutex_lock(mu);
    bool open = (*until_ms != 0LL && now < *until_ms);
    pthread_mutex_unlock(mu);
    return open;
}

static void
unixnu_acd_cb_ok(pthread_mutex_t *mu, int64_t *until_ms, int64_t *backoff_ms, int64_t base_ms)
{
    pthread_mutex_lock(mu);
    *until_ms = 0LL;
    *backoff_ms = base_ms;
    pthread_mutex_unlock(mu);
}

static void
unixnu_acd_cb_fail(pthread_mutex_t *mu, int64_t *until_ms, int64_t *backoff_ms, int64_t max_ms)
{
    int64_t now = unixnu_monotonic_ms();
    pthread_mutex_lock(mu);
    *until_ms = now + *backoff_ms;
    if (*backoff_ms < max_ms) {
        int64_t next = *backoff_ms * 2LL;
        *backoff_ms = next > max_ms ? max_ms : next;
    }
    pthread_mutex_unlock(mu);
}

static NSURLSession *
unixnu_acd_http_session(void)
{
    static NSURLSession *session = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.timeoutIntervalForRequest = 16.0;
        cfg.timeoutIntervalForResource = 20.0;
        cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
        cfg.HTTPShouldSetCookies = NO;
        cfg.HTTPCookieStorage = nil;
        cfg.URLCache = nil;
        cfg.HTTPMaximumConnectionsPerHost = 8;
        session = [NSURLSession sessionWithConfiguration:cfg];
    });
    return session;
}

static NSData *
unixnu_acd_sync_http(NSURLRequest *req, int64_t timeout_sec, size_t max_body, long *status_out)
{
    if (status_out != NULL) *status_out = 0L;
    NSURLSession *sess = unixnu_acd_http_session();
    if (sess == nil || req == nil || timeout_sec <= 0 || max_body == 0u) {
        return nil;
    }
    __block NSData *respData = nil;
    __block long respStatus = 0L;
    __block bool timedOut = false;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDataTask *task = [sess dataTaskWithRequest:req
        completionHandler:^(NSData *body, NSURLResponse *resp, NSError *err) {
            (void)err;
            long st = [resp isKindOfClass:[NSHTTPURLResponse class]]
                ? (long)((NSHTTPURLResponse *)resp).statusCode : 0L;
            NSData *kept = (body.length > 0u && body.length <= max_body) ? [body copy] : nil;
            pthread_mutex_lock(&g_acd_http_mu);
            if (!timedOut) {
                respStatus = st;
                respData = kept;
            }
            pthread_mutex_unlock(&g_acd_http_mu);
            dispatch_semaphore_signal(sem);
        }];
    if (task == nil) return nil;
    [task resume];
    long waited = dispatch_semaphore_wait(sem,
        dispatch_time(DISPATCH_TIME_NOW, timeout_sec * NSEC_PER_SEC));
    NSData *outData = nil;
    long outStatus = 0L;
    pthread_mutex_lock(&g_acd_http_mu);
    if (waited != 0) {
        timedOut = true;
        respData = nil;
    } else {
        outData = respData;
        outStatus = respStatus;
    }
    pthread_mutex_unlock(&g_acd_http_mu);
    if (waited != 0) {
        [task cancel];
        return nil;
    }
    if (status_out != NULL) *status_out = outStatus;
    return outData;
}

static NSData *
unixnu_acd_sapd_sign(NSData *data)
{
    if (!g_is_accountsd || g_disabled || t_in_acd_sapd > 0 ||
        data == nil || ![data isKindOfClass:[NSData class]] ||
        data.length == 0u || data.length > 4u * 1024u * 1024u) {
        return nil;
    }
    if (unixnu_acd_cb_open(&g_acd_sapd_cb_mu, &g_acd_sapd_cb_until_ms)) {
        return nil;
    }
    NSURL *url = [NSURL URLWithString:@UNIXNU_ACD_SAPD_SIGN_URL];
    if (url == nil) return nil;
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.HTTPBody = data;
    [req setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];

    t_in_acd_sapd++;
    long status = 0L;
    NSData *body = unixnu_acd_sync_http(req, 15, 65536u, &status);
    t_in_acd_sapd--;
    if (status > 0L) {
        unixnu_acd_cb_ok(&g_acd_sapd_cb_mu, &g_acd_sapd_cb_until_ms, &g_acd_sapd_cb_backoff_ms, 2000LL);
    } else {
        unixnu_acd_cb_fail(&g_acd_sapd_cb_mu, &g_acd_sapd_cb_until_ms, &g_acd_sapd_cb_backoff_ms, 16000LL);
    }
    if (__atomic_fetch_add(&g_acd_mescal_log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
        char buf[128];
        snprintf(buf, sizeof(buf), "Mescal[accountsd] in=%lu http=%ld sig=%lu",
                 (unsigned long)data.length, status, (unsigned long)body.length);
        unixnu_diag_log(buf);
    }
    return (status == 200L && body.length > 0u) ? body : nil;
}

static id (*orig_acd_mescal_sess_sign_err)(id, SEL, id, id, NSError *__autoreleasing *);
static id
hook_acd_mescal_sess_sign_err(id self, SEL _cmd, id data, id bag, NSError *__autoreleasing *error)
{
    NSData *sig = unixnu_acd_sapd_sign(data);
    if (sig.length > 0u) {
        if (error != NULL) *error = nil;
        return sig;
    }
    return orig_acd_mescal_sess_sign_err != NULL
        ? orig_acd_mescal_sess_sign_err(self, _cmd, data, bag, error) : nil;
}

static id (*orig_acd_mescal_sess_sign_bag)(id, SEL, id, id);
static id
hook_acd_mescal_sess_sign_bag(id self, SEL _cmd, id data, id bag)
{
    NSData *sig = unixnu_acd_sapd_sign(data);
    Class promiseCls = objc_getClass("AMSPromise");
    if (sig.length > 0u && promiseCls != Nil) {
        id p = ((id (*)(id, SEL, id))objc_msgSend)((id)promiseCls, sel_registerName("promiseWithResult:"), sig);
        if (p != nil) return p;
    }
    return orig_acd_mescal_sess_sign_bag != NULL
        ? orig_acd_mescal_sess_sign_bag(self, _cmd, data, bag) : nil;
}

static id (*orig_acd_mescal_sig_promise)(id, SEL, id, NSInteger, id);
static id
hook_acd_mescal_sig_promise(id self, SEL _cmd, id data, NSInteger type, id bag)
{
    NSData *sig = unixnu_acd_sapd_sign(data);
    Class promiseCls = objc_getClass("AMSPromise");
    if (sig.length > 0u && promiseCls != Nil) {
        id p = ((id (*)(id, SEL, id))objc_msgSend)((id)promiseCls, sel_registerName("promiseWithResult:"), sig);
        if (p != nil) return p;
    }
    return orig_acd_mescal_sig_promise != NULL
        ? orig_acd_mescal_sig_promise(self, _cmd, data, type, bag) : nil;
}

static id (*orig_acd_fp_sign_data)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_acd_fp_sign_data(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
    NSData *sig = unixnu_acd_sapd_sign(data);
    if (sig.length > 0u) {
        if (error != NULL) *error = nil;
        return sig;
    }
    return orig_acd_fp_sign_data != NULL
        ? orig_acd_fp_sign_data(self, _cmd, data, error) : nil;
}

typedef id (*unixnu_fp_init_fn_t)(__attribute__((ns_consumed)) id, SEL, NSInteger, id,
    NSError *__autoreleasing *) __attribute__((ns_returns_retained));
typedef id (*unixnu_objc_alloc_fn_t)(id, SEL) __attribute__((ns_returns_retained));
static unixnu_fp_init_fn_t orig_acd_fp_init_type = NULL;

__attribute__((ns_returns_retained))
static id
hook_acd_fp_init_type(__attribute__((ns_consumed)) id self, SEL _cmd, NSInteger type, id logKey,
    NSError *__autoreleasing *error)
{
    if (!unixnu_acd_cb_open(&g_acd_fp_cb_mu, &g_acd_fp_cb_until_ms) && orig_acd_fp_init_type != NULL) {
        NSError *e = nil;
        id res = orig_acd_fp_init_type(self, _cmd, type, logKey, &e);
        if (res != nil) {
            unixnu_acd_cb_ok(&g_acd_fp_cb_mu, &g_acd_fp_cb_until_ms, &g_acd_fp_cb_backoff_ms, 15000LL);
            if (error != NULL) *error = e;
            return res;
        }
        unixnu_acd_cb_fail(&g_acd_fp_cb_mu, &g_acd_fp_cb_until_ms, &g_acd_fp_cb_backoff_ms, 120000LL);
    }
    if (error != NULL) *error = nil;
    Class cls = objc_getClass("AMSMescalFairPlay");
    if (cls == Nil) return nil;
    id stub = ((unixnu_objc_alloc_fn_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
    if (stub != nil) {
        objc_setAssociatedObject(stub, kUnixnuAcdFpStubKey, @YES, OBJC_ASSOCIATION_RETAIN);
    }
    return stub;
}

static id (*orig_acd_fp_exchange_data)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_acd_fp_exchange_data(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
    if (objc_getAssociatedObject(self, kUnixnuAcdFpStubKey) != nil) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"AMSErrorDomain"
                                         code:204
                                     userInfo:@{ NSLocalizedDescriptionKey: @"sapd loopback unavailable" }];
        }
        return nil;
    }
    return orig_acd_fp_exchange_data != NULL
        ? orig_acd_fp_exchange_data(self, _cmd, data, error) : nil;
}

static BOOL
hook_acd_fp_is_complete(id self, SEL _cmd)
{
    (void)self;
    (void)_cmd;
    return YES;
}

static BOOL (*orig_acd_fp_verify_sig)(id, SEL, id, id, NSError *__autoreleasing *);
static BOOL
hook_acd_fp_verify_sig(id self, SEL _cmd, id sig, id data, NSError *__autoreleasing *error)
{
    if (objc_getAssociatedObject(self, kUnixnuAcdFpStubKey) != nil) {
        if (error != NULL) *error = nil;
        return YES;
    }
    return orig_acd_fp_verify_sig != NULL
        ? orig_acd_fp_verify_sig(self, _cmd, sig, data, error) : NO;
}

static BOOL (*orig_acd_fp_verify_prime)(id, SEL, id, NSError *__autoreleasing *);
static BOOL
hook_acd_fp_verify_prime(id self, SEL _cmd, id sig, NSError *__autoreleasing *error)
{
    if (objc_getAssociatedObject(self, kUnixnuAcdFpStubKey) != nil) {
        if (error != NULL) *error = nil;
        return YES;
    }
    return orig_acd_fp_verify_prime != NULL
        ? orig_acd_fp_verify_prime(self, _cmd, sig, error) : NO;
}

static uint64_t
unixnu_acd_extract_dsid(id account)
{
    if (account == nil) return 0ULL;
    SEL dsidSel = sel_registerName("ams_DSID");
    if (![account respondsToSelector:dsidSel]) return 0ULL;
    id d = ((id (*)(id, SEL))objc_msgSend)(account, dsidSel);
    if ([d isKindOfClass:[NSNumber class]]) {
        return [(NSNumber *)d unsignedLongLongValue];
    }
    if ([d isKindOfClass:[NSString class]]) {
        uint64_t v = 0ULL;
        if (rw_anisette_parse_u64_strict([(NSString *)d UTF8String], &v)) {
            return v;
        }
    }
    return 0ULL;
}

static NSData *
unixnu_acd_ani_req(NSString *method, NSString *suffix, NSString *contentType,
                   NSData *reqBody, long *statusOut)
{
    if (statusOut != NULL) *statusOut = 0L;
    if (t_in_acd_ani > 0 || method == nil || suffix == nil) return nil;
    if ([method isEqualToString:@"GET"] &&
        unixnu_acd_cb_open(&g_acd_ani_cb_mu, &g_acd_ani_cb_until_ms)) {
        return nil;
    }
    char url_buf[256];
    if (!unixnu_read_anisette_url(url_buf, sizeof(url_buf)) ||
        !rw_anisette_is_loopback_url(url_buf)) {
        return nil;
    }
    NSString *baseStr = [NSString stringWithUTF8String:url_buf];
    if (baseStr == nil) return nil;
    NSString *trimmed = [baseStr hasSuffix:@"/"] ? [baseStr substringToIndex:baseStr.length - 1u] : baseStr;
    NSURL *url = [NSURL URLWithString:[trimmed stringByAppendingString:suffix]];
    if (url == nil) return nil;

    t_in_acd_ani++;
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = method;
    [req setValue:@"UniXNUAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
    [req setValue:@"application/json" forHTTPHeaderField:@"Accept"];
    if (contentType != nil) [req setValue:contentType forHTTPHeaderField:@"Content-Type"];
    if (reqBody != nil) req.HTTPBody = reqBody;

    long st = 0L;
    NSData *resp = unixnu_acd_sync_http(req, 18, 65536u, &st);
    t_in_acd_ani--;
    if (st == 0L || st == 503L) {
        unixnu_acd_cb_fail(&g_acd_ani_cb_mu, &g_acd_ani_cb_until_ms, &g_acd_ani_cb_backoff_ms, 16000LL);
    } else {
        unixnu_acd_cb_ok(&g_acd_ani_cb_mu, &g_acd_ani_cb_until_ms, &g_acd_ani_cb_backoff_ms, 2000LL);
    }
    if (statusOut != NULL) *statusOut = st;
    return resp;
}

static NSDictionary *
unixnu_acd_ams_anisette_headers(long type, id account)
{
    char url_buf[256];
    if (!unixnu_read_anisette_url(url_buf, sizeof(url_buf)) ||
        !rw_anisette_is_loopback_url(url_buf)) {
        return nil;
    }
    NSDictionary *out = nil;
    long st = 0L;
    if (type == 2L) {
        NSData *resp = unixnu_acd_ani_req(@"GET", @"/store", nil, nil, &st);
        if (st == 200L && resp.length > 0u) {
            id parsed = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
            if ([parsed isKindOfClass:[NSDictionary class]]) {
                id otp = ((NSDictionary *)parsed)[@"X-Apple-AMD"];
                id mid = ((NSDictionary *)parsed)[@"X-Apple-AMD-M"];
                if ([otp isKindOfClass:[NSString class]] && [(NSString *)otp length] > 0u &&
                    [mid isKindOfClass:[NSString class]] && [(NSString *)mid length] > 0u) {
                    out = @{ @"X-Apple-AMD": otp, @"X-Apple-AMD-M": mid };
                }
            }
        }
    } else if (type == 1L) {
        uint64_t dsid = unixnu_acd_extract_dsid(account);
        if (dsid == 0ULL || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1ULL)) {
            out = @{};
        } else {
            NSString *suffix = [NSString stringWithFormat:@"/md?dsid=%llu", (unsigned long long)dsid];
            NSData *resp = unixnu_acd_ani_req(@"GET", suffix, nil, nil, &st);
            if (st == 200L && resp.length > 0u) {
                id parsed = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
                if ([parsed isKindOfClass:[NSDictionary class]]) {
                    id otp = ((NSDictionary *)parsed)[@"X-Apple-MD"];
                    id mid = ((NSDictionary *)parsed)[@"X-Apple-MD-M"];
                    if ([otp isKindOfClass:[NSString class]] && [(NSString *)otp length] > 0u &&
                        [mid isKindOfClass:[NSString class]] && [(NSString *)mid length] > 0u) {
                        out = @{ @"X-Apple-MD": otp, @"X-Apple-MD-M": mid };
                    }
                }
            } else if (st == 404L) {
                out = @{};
            }
        }
    }
    if (__atomic_fetch_add(&g_acd_ani_log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
        char buf[192];
        snprintf(buf, sizeof(buf), "AMSAnisette[accountsd] type=%ld http=%ld ok=%d keys=[%s]",
                 type, st, out != nil ? 1 : 0, unixnu_sorted_keys_summary(out).UTF8String ?: "-");
        unixnu_diag_log(buf);
    }
    return out;
}

static id (*orig_acd_ams_ani_ihdrs)(id, SEL, id, id, long);
static id
hook_acd_ams_ani_ihdrs(id self, SEL _cmd, id req, id account, long type)
{
    NSDictionary *hdrs = unixnu_acd_ams_anisette_headers(type, account);
    if (hdrs != nil) return hdrs;
    return orig_acd_ams_ani_ihdrs != NULL
        ? orig_acd_ams_ani_ihdrs(self, _cmd, req, account, type) : nil;
}

static bool
unixnu_acd_trigger_erase(long type, id account, bool *limited_out)
{
    if (limited_out != NULL) *limited_out = false;
    if (t_in_acd_ani > 0 || (type != 1L && type != 2L)) return false;
    uint64_t dsid = (type == 1L) ? unixnu_acd_extract_dsid(account) : 0ULL;
    if (type == 1L && (dsid == 0ULL || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1ULL))) {
        return false;
    }
    int64_t now = (int64_t)time(NULL);
    pthread_mutex_lock(&g_acd_reprov_mu);
    if (g_acd_last_reprov[type] > 0 && now >= g_acd_last_reprov[type] &&
        (now - g_acd_last_reprov[type]) < 15LL) {
        pthread_mutex_unlock(&g_acd_reprov_mu);
        if (limited_out != NULL) *limited_out = true;
        return false;
    }
    g_acd_last_reprov[type] = now;
    pthread_mutex_unlock(&g_acd_reprov_mu);

    NSString *suffix = (type == 2L)
        ? @"/store/erase"
        : [NSString stringWithFormat:@"/md/erase?dsid=%llu", (unsigned long long)dsid];
    long st = 0L;
    (void)unixnu_acd_ani_req(@"POST", suffix, nil, nil, &st);
    char buf[128];
    snprintf(buf, sizeof(buf), "AMSAnisette[accountsd] erase type=%ld http=%ld", type, st);
    unixnu_diag_log(buf);
    return (st == 200L);
}

static id (*orig_acd_ams_ani_erase)(id, SEL, long, id);
static id
hook_acd_ams_ani_erase(id self, SEL _cmd, long type, id account)
{
    char url_buf[256];
    if (unixnu_read_anisette_url(url_buf, sizeof(url_buf)) &&
        rw_anisette_is_loopback_url(url_buf) && (type == 1L || type == 2L)) {
        bool limited = false;
        if (unixnu_acd_trigger_erase(type, account, &limited)) {
            Class actCls = objc_getClass("AMSURLAction");
            if (actCls != Nil) {
                id retry = ((id (*)(id, SEL))objc_msgSend)((id)actCls, sel_registerName("retryAction"));
                if (retry != nil) return retry;
            }
        }
        if (limited) return nil;
    }
    return orig_acd_ams_ani_erase != NULL
        ? orig_acd_ams_ani_erase(self, _cmd, type, account) : nil;
}

static id (*orig_acd_ams_ani_sync)(id, SEL, id, long, id, id);
static id
hook_acd_ams_ani_sync(id self, SEL _cmd, id actionData, long type, id account, id bag)
{
    char url_buf[256];
    if (unixnu_read_anisette_url(url_buf, sizeof(url_buf)) &&
        rw_anisette_is_loopback_url(url_buf) && (type == 1L || type == 2L)) {
        bool limited = false;
        if (unixnu_acd_trigger_erase(type, account, &limited)) {
            Class actCls = objc_getClass("AMSURLAction");
            if (actCls != Nil) {
                id retry = ((id (*)(id, SEL))objc_msgSend)((id)actCls, sel_registerName("retryAction"));
                if (retry != nil) return retry;
            }
        }
        if (limited) return nil;
    }
    return orig_acd_ams_ani_sync != NULL
        ? orig_acd_ams_ani_sync(self, _cmd, actionData, type, account, bag) : nil;
}

static NSData *(*orig_acd_ams_prov_start)(id, SEL, uint32_t *, NSError *__autoreleasing *);
static NSData *
hook_acd_ams_prov_start(id self, SEL _cmd, uint32_t *outSessionID, NSError *__autoreleasing *error)
{
    long type = [self respondsToSelector:sel_registerName("type")]
        ? ((long (*)(id, SEL))objc_msgSend)(self, sel_registerName("type")) : 0L;
    id account = [self respondsToSelector:sel_registerName("account")]
        ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("account")) : nil;
    id dataObj = [self respondsToSelector:sel_registerName("data")]
        ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("data")) : nil;
    NSData *spim = [dataObj isKindOfClass:[NSData class]] ? (NSData *)dataObj : nil;
    uint64_t dsid = (type == 1L) ? unixnu_acd_extract_dsid(account) : 0ULL;

    char url_buf[256];
    bool loopback = unixnu_read_anisette_url(url_buf, sizeof(url_buf)) &&
                    rw_anisette_is_loopback_url(url_buf);
    if (!loopback || (type != 1L && type != 2L) || (type == 1L && dsid == 0ULL) || spim.length == 0u) {
        return orig_acd_ams_prov_start != NULL
            ? orig_acd_ams_prov_start(self, _cmd, outSessionID, error) : nil;
    }
    NSString *suffix = (type == 2L)
        ? @"/store/start"
        : [NSString stringWithFormat:@"/md/start?dsid=%llu", (unsigned long long)dsid];
    long st = 0L;
    NSData *resp = unixnu_acd_ani_req(@"POST", suffix, @"application/octet-stream", spim, &st);
    if (st == 200L && resp.length > 0u) {
        id parsed = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
        if ([parsed isKindOfClass:[NSDictionary class]]) {
            id sidObj = ((NSDictionary *)parsed)[@"session_id"];
            id cpimB64 = ((NSDictionary *)parsed)[@"cpim"];
            uint32_t sid = [sidObj isKindOfClass:[NSNumber class]] ? [(NSNumber *)sidObj unsignedIntValue] : 0u;
            NSData *cpim = [cpimB64 isKindOfClass:[NSString class]]
                ? [[NSData alloc] initWithBase64EncodedString:(NSString *)cpimB64 options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
            if (sid > 0u && cpim.length > 0u) {
                if (outSessionID != NULL) *outSessionID = sid;
                if (error != NULL) *error = nil;
                char buf[160];
                snprintf(buf, sizeof(buf), "AMSProvStart[accountsd] OK type=%ld sid=%u spim=%lu cpim=%lu",
                         type, sid, (unsigned long)spim.length, (unsigned long)cpim.length);
                unixnu_diag_log(buf);
                return cpim;
            }
        }
    }
    char buf[160];
    snprintf(buf, sizeof(buf), "AMSProvStart[accountsd] FAIL type=%ld http=%ld", type, st);
    unixnu_diag_log(buf);
    if (error != NULL) {
        *error = [NSError errorWithDomain:@"AMSErrorDomain"
                                     code:307
                                 userInfo:@{ NSLocalizedDescriptionKey: @"unixnu-anisetted start provisioning failed" }];
    }
    return nil;
}

static BOOL (*orig_acd_ams_prov_finish)(id, SEL, id, uint32_t, NSError *__autoreleasing *);
static BOOL
hook_acd_ams_prov_finish(id self, SEL _cmd, id result, uint32_t sessionID, NSError *__autoreleasing *error)
{
    long type = [self respondsToSelector:sel_registerName("type")]
        ? ((long (*)(id, SEL))objc_msgSend)(self, sel_registerName("type")) : 0L;
    id account = [self respondsToSelector:sel_registerName("account")]
        ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("account")) : nil;
    uint64_t dsid = (type == 1L) ? unixnu_acd_extract_dsid(account) : 0ULL;

    char url_buf[256];
    bool loopback = unixnu_read_anisette_url(url_buf, sizeof(url_buf)) &&
                    rw_anisette_is_loopback_url(url_buf);
    if (!loopback || (type != 1L && type != 2L) || (type == 1L && dsid == 0ULL) || sessionID == 0u) {
        return orig_acd_ams_prov_finish != NULL
            ? orig_acd_ams_prov_finish(self, _cmd, result, sessionID, error) : NO;
    }

    id obj = (result != nil && [result respondsToSelector:sel_registerName("object")])
        ? ((id (*)(id, SEL))objc_msgSend)(result, sel_registerName("object")) : nil;
    NSDictionary *dict = [obj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)obj : nil;
    id si = dict[@"settingInfo"];
    id tk = dict[@"transportKey"];
    id kb = dict[@"keybag"];

    NSData *kbData = nil;
    if ([kb isKindOfClass:[NSData class]] && [(NSData *)kb length] > 0u) {
        kbData = (NSData *)kb;
    } else if ([kb isKindOfClass:[NSString class]] && [(NSString *)kb length] > 0u) {
        kbData = [[NSData alloc] initWithBase64EncodedString:(NSString *)kb options:NSDataBase64DecodingIgnoreUnknownCharacters];
    }
    if (kbData.length > 0u) {
        Class kbCls = objc_getClass("AMSKeybag");
        if (kbCls != Nil) {
            id kbInst = ((id (*)(id, SEL))objc_msgSend)((id)kbCls, sel_registerName("sharedInstance"));
            if (kbInst != nil && [kbInst respondsToSelector:sel_registerName("importKeybagWithData:error:")]) {
                NSError *kbErr = nil;
                BOOL kbOk = ((BOOL (*)(id, SEL, id, NSError *__autoreleasing *))objc_msgSend)(
                    kbInst, sel_registerName("importKeybagWithData:error:"), kbData, &kbErr);
                if (!kbOk) {
                    unixnu_diag_log("AMSProvFinish[accountsd] importKeybag failed");
                    if (error != NULL) *error = kbErr;
                    return NO;
                }
            }
        }
    }

    NSString *siStr = [si isKindOfClass:[NSString class]] ? (NSString *)si
        : ([si isKindOfClass:[NSData class]] ? [(NSData *)si base64EncodedStringWithOptions:0] : nil);
    NSString *tkStr = [tk isKindOfClass:[NSString class]] ? (NSString *)tk
        : ([tk isKindOfClass:[NSData class]] ? [(NSData *)tk base64EncodedStringWithOptions:0] : nil);
    if (siStr.length == 0u || tkStr.length == 0u) {
        unixnu_diag_log("AMSProvFinish[accountsd] missing settingInfo/transportKey");
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"AMSErrorDomain"
                                         code:307
                                     userInfo:@{ NSLocalizedDescriptionKey: @"finish provisioning missing fields" }];
        }
        return NO;
    }
    NSDictionary *payload = @{ @"settingInfo": siStr, @"transportKey": tkStr };
    NSData *jsonBody = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
    NSString *suffix = (type == 2L)
        ? [NSString stringWithFormat:@"/store/finish?session_id=%u", sessionID]
        : [NSString stringWithFormat:@"/md/finish?dsid=%llu&session_id=%u", (unsigned long long)dsid, sessionID];
    long st = 0L;
    (void)unixnu_acd_ani_req(@"POST", suffix, @"application/json", jsonBody, &st);
    char buf[160];
    snprintf(buf, sizeof(buf), "AMSProvFinish[accountsd] type=%ld sid=%u http=%ld", type, sessionID, st);
    unixnu_diag_log(buf);
    if (st == 200L) {
        if (error != NULL) *error = nil;
        return YES;
    }
    if (error != NULL) {
        *error = [NSError errorWithDomain:@"AMSErrorDomain"
                                     code:307
                                 userInfo:@{ NSLocalizedDescriptionKey: @"unixnu-anisetted finish provisioning failed" }];
    }
    return NO;
}

static NSInteger
hook_acd_reverse_push_disabled(id self, SEL _cmd)
{
    (void)self;
    (void)_cmd;
    return 2L;
}

static id (*orig_acd_should_enable_rp)(id, SEL, id);
static id
hook_acd_should_enable_rp(id self, SEL _cmd, id task)
{
    Class promiseCls = objc_getClass("AMSPromise");
    Class boolCls = objc_getClass("AMSBoolean");
    if (promiseCls != Nil && boolCls != Nil) {
        id noObj = ((id (*)(id, SEL, BOOL))objc_msgSend)((id)boolCls, sel_registerName("booleanWithBool:"), NO);
        id p = noObj != nil ? ((id (*)(id, SEL, id))objc_msgSend)((id)promiseCls, sel_registerName("promiseWithResult:"), noObj) : nil;
        if (p != nil) return p;
    }
    return orig_acd_should_enable_rp != NULL ? orig_acd_should_enable_rp(self, _cmd, task) : nil;
}

static BOOL
hook_acd_no_remote_signing(id self, SEL _cmd)
{
    (void)self;
    (void)_cmd;
    return NO;
}

static id
hook_acd_fp_devtype(id self, SEL _cmd)
{
    (void)self;
    (void)_cmd;
    return nil;
}

static void (*orig_acd_sess_create)(id, SEL, id, unsigned long long, id, id, id);
static void
hook_acd_sess_create(id self, SEL _cmd, id req, unsigned long long sp, id activity, id h1, id h2)
{
    id effReq = req;
    if (g_is_accountsd && [req isKindOfClass:[NSURLRequest class]]) {
        NSURLRequest *urlReq = (NSURLRequest *)req;
        NSURL *url = urlReq.URL;
        NSString *method = urlReq.HTTPMethod;
        NSString *host = url.host;
        NSString *path = url.path;
        if (url != nil && method != nil && host != nil && path != nil &&
            rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_FAST,
                method.UTF8String, host.UTF8String, path.UTF8String) != RW_AUTH_NATIVE_OFF) {
            char url_buf[256];
            bool ani_on = unixnu_read_anisette_url(url_buf, sizeof(url_buf));
            rw_auth_native_mode_t rawMode = rw_auth_native_read_mode_uid(RW_AUTH_NATIVE_MODE_PATH, (uid_t)0);
            rw_auth_native_mode_t effMode = rw_auth_native_should_rewrite(
                g_is_accountsd, ani_on, rawMode, method.UTF8String, host.UTF8String, path.UTF8String);
            if (effMode == RW_AUTH_NATIVE_FAST) {
                NSURLComponents *comps = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
                if (comps != nil) {
                    comps.path = @"/auth/v1/native/fast";
                    NSURL *newURL = comps.URL;
                    NSMutableURLRequest *mreq = [urlReq mutableCopy];
                    if (newURL != nil && mreq != nil) {
                        mreq.URL = newURL;
                        effReq = mreq;
                    }
                }
            } else if (effMode == RW_AUTH_NATIVE_ITUNES_UA) {
                NSMutableURLRequest *mreq = [urlReq mutableCopy];
                if (mreq != nil) {
                    [mreq setValue:@RW_AUTH_NATIVE_ITUNES_UA_STR forHTTPHeaderField:@"User-Agent"];
                    effReq = mreq;
                }
            }
            if (__atomic_fetch_add(&g_acd_auth_log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
                NSDictionary *hf = [(NSURLRequest *)effReq allHTTPHeaderFields];
                int has_amd = 0, has_md = 0, has_sig = 0, has_gs = 0, has_aaci = 0;
                for (id k in hf) {
                    if (![k isKindOfClass:[NSString class]]) continue;
                    NSString *lk = [(NSString *)k lowercaseString];
                    if ([lk isEqualToString:@"x-apple-amd"]) has_amd = 1;
                    else if ([lk isEqualToString:@"x-apple-md"]) has_md = 1;
                    else if ([lk isEqualToString:@"x-apple-actionsignature"]) has_sig = 1;
                    else if ([lk isEqualToString:@"x-apple-gs-token"]) has_gs = 1;
                    else if ([lk isEqualToString:@"x-apple-age-area-compliance-id"]) has_aaci = 1;
                }
                char buf[220];
                snprintf(buf, sizeof(buf),
                         "ACD auth_native path=%s mode=%d has_amd=%d has_md=%d has_sig=%d has_gs=%d has_aaci=%d body=%lu",
                         ((NSURLRequest *)effReq).URL.path.UTF8String ?: "-",
                         (int)effMode, has_amd, has_md, has_sig, has_gs, has_aaci,
                         (unsigned long)((NSURLRequest *)effReq).HTTPBody.length);
                unixnu_diag_log(buf);
            }
        }
    }
    if (orig_acd_sess_create != NULL) {
        orig_acd_sess_create(self, _cmd, effReq, sp, activity, h1, h2);
    }
}

static id (*orig_acd_moc)(id, SEL) = NULL;

static id
hook_acd_moc(id self, SEL _cmd)
{
    static int ran = 0;
    id (*fn)(id, SEL) = __atomic_load_n(&orig_acd_moc, __ATOMIC_ACQUIRE);
    id ctx = fn != NULL ? fn(self, _cmd) : nil;
    if (__atomic_exchange_n(&ran, 1, __ATOMIC_ACQ_REL) == 0) {
        Class initCls = objc_getClass("ACDDatabaseInitializer");
        if (initCls != Nil) {
            id alloc = ((id (*)(id, SEL))objc_msgSend)((id)initCls, sel_registerName("alloc"));
            id initr = alloc != nil ? ((id (*)(id, SEL, id))objc_msgSend)(
                alloc, sel_registerName("initWithDatabaseConnection:"), self) : nil;
            if (initr != nil) {
                ((void (*)(id, SEL))objc_msgSend)(initr, sel_registerName("_addiTunesStoreAccountType"));
                NSError *err = nil;
                BOOL ok = ((BOOL (*)(id, SEL, NSError *__autoreleasing *))objc_msgSend)(
                    self, sel_registerName("saveWithError:"), &err);
                char buf[256];
                snprintf(buf, sizeof(buf), "accountsd _addiTunesStoreAccountType saved=%d err=%s",
                         ok ? 1 : 0, err != nil ? err.localizedDescription.UTF8String : "none");
                unixnu_diag_log(buf);
            }
        }
    }
    return ctx;
}

static void unixnu_install_active_hooks(void);

static BOOL (*orig_acd_bundle_load)(id, SEL);
static BOOL
hook_acd_bundle_load(id self, SEL _cmd)
{
    BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_acd_bundle_load, __ATOMIC_ACQUIRE);
    if (fn == NULL) return NO;
    uint32_t before = __atomic_load_n(&g_acd_late_image_epoch, __ATOMIC_ACQUIRE);
    BOOL ok = fn(self, _cmd);
    uint32_t after = __atomic_load_n(&g_acd_late_image_epoch, __ATOMIC_ACQUIRE);
    if (after != before && t_in_acd_bundle_rehook == 0) {
        t_in_acd_bundle_rehook++;
        unixnu_install_active_hooks();
        t_in_acd_bundle_rehook--;
    }
    return ok;
}

static BOOL (*orig_acd_bundle_load_err)(id, SEL, NSError *__autoreleasing *);
static BOOL
hook_acd_bundle_load_err(id self, SEL _cmd, NSError *__autoreleasing *error)
{
    BOOL (*fn)(id, SEL, NSError *__autoreleasing *) = __atomic_load_n(&orig_acd_bundle_load_err, __ATOMIC_ACQUIRE);
    if (fn == NULL) return NO;
    uint32_t before = __atomic_load_n(&g_acd_late_image_epoch, __ATOMIC_ACQUIRE);
    BOOL ok = fn(self, _cmd, error);
    uint32_t after = __atomic_load_n(&g_acd_late_image_epoch, __ATOMIC_ACQUIRE);
    if (after != before && t_in_acd_bundle_rehook == 0) {
        t_in_acd_bundle_rehook++;
        unixnu_install_active_hooks();
        t_in_acd_bundle_rehook--;
    }
    return ok;
}

static Class (*orig_acd_bundle_principal_class)(id, SEL);
static Class
hook_acd_bundle_principal_class(id self, SEL _cmd)
{
    Class (*fn)(id, SEL) = __atomic_load_n(&orig_acd_bundle_principal_class, __ATOMIC_ACQUIRE);
    if (fn == NULL) return Nil;
    uint32_t before = __atomic_load_n(&g_acd_late_image_epoch, __ATOMIC_ACQUIRE);
    Class cls = fn(self, _cmd);
    uint32_t after = __atomic_load_n(&g_acd_late_image_epoch, __ATOMIC_ACQUIRE);
    if (after != before && t_in_acd_bundle_rehook == 0) {
        t_in_acd_bundle_rehook++;
        unixnu_install_active_hooks();
        t_in_acd_bundle_rehook--;
    }
    return cls;
}

static void
install_accountsd_hooks(void)
{
    static bool done_acd = false;
    static bool done_bundle = false;
    static bool done_mescal = false;
    static bool done_ani = false;
    static bool done_ams = false;
    static bool done_rp = false;

    if (!done_acd &&
        unixnu_swizzle_method("ACDDatabaseConnection", "managedObjectContext", false,
                              (IMP)hook_acd_moc, (IMP *)&orig_acd_moc)) {
        done_acd = true;
    }
    if (!done_bundle && objc_getClass("NSBundle") != Nil) {
        int c = 0;
        c += unixnu_swizzle_method("NSBundle", "load", false,
                                   (IMP)hook_acd_bundle_load, (IMP *)&orig_acd_bundle_load) ? 1 : 0;
        c += unixnu_swizzle_method("NSBundle", "loadAndReturnError:", false,
                                   (IMP)hook_acd_bundle_load_err, (IMP *)&orig_acd_bundle_load_err) ? 1 : 0;
        c += unixnu_swizzle_method("NSBundle", "principalClass", false,
                                   (IMP)hook_acd_bundle_principal_class, (IMP *)&orig_acd_bundle_principal_class) ? 1 : 0;
        if (c > 0) done_bundle = true;
    }
    if (!done_mescal &&
        (objc_getClass("AMSMescalSession") != Nil ||
         objc_getClass("AMSMescal") != Nil ||
         objc_getClass("AMSMescalFairPlay") != Nil)) {
        int c = 0;
        c += unixnu_swizzle_method("AMSMescalSession", "signData:bag:error:", false,
                                   (IMP)hook_acd_mescal_sess_sign_err, (IMP *)&orig_acd_mescal_sess_sign_err) ? 1 : 0;
        c += unixnu_swizzle_method("AMSMescalSession", "signData:bag:", false,
                                   (IMP)hook_acd_mescal_sess_sign_bag, (IMP *)&orig_acd_mescal_sess_sign_bag) ? 1 : 0;
        c += unixnu_swizzle_method("AMSMescal", "signaturePromiseFromData:type:bag:", true,
                                   (IMP)hook_acd_mescal_sig_promise, (IMP *)&orig_acd_mescal_sig_promise) ? 1 : 0;
        c += unixnu_swizzle_method("AMSMescalFairPlay", "signData:error:", false,
                                   (IMP)hook_acd_fp_sign_data, (IMP *)&orig_acd_fp_sign_data) ? 1 : 0;
        c += unixnu_swizzle_method("AMSMescalFairPlay", "initWithMescalType:logKey:error:", false,
                                   (IMP)hook_acd_fp_init_type, (IMP *)&orig_acd_fp_init_type) ? 1 : 0;
        c += unixnu_swizzle_method("AMSMescalFairPlay", "exchangeData:error:", false,
                                   (IMP)hook_acd_fp_exchange_data, (IMP *)&orig_acd_fp_exchange_data) ? 1 : 0;
        c += unixnu_swizzle_method("AMSMescalFairPlay", "isComplete", false,
                                   (IMP)hook_acd_fp_is_complete, NULL) ? 1 : 0;
        c += unixnu_swizzle_method("AMSMescalFairPlay", "verifySignature:forData:error:", false,
                                   (IMP)hook_acd_fp_verify_sig, (IMP *)&orig_acd_fp_verify_sig) ? 1 : 0;
        c += unixnu_swizzle_method("AMSMescalFairPlay", "verifyPrimeSignature:error:", false,
                                   (IMP)hook_acd_fp_verify_prime, (IMP *)&orig_acd_fp_verify_prime) ? 1 : 0;
        if (c > 0) {
            done_mescal = true;
            char buf[96];
            snprintf(buf, sizeof(buf), "accountsd Mescal hooks installed (%d)", c);
            unixnu_diag_log(buf);
        }
    }
    if (!done_ani && objc_getClass("AMSAnisette") != Nil) {
        int c = 0;
        c += unixnu_swizzle_method("AMSAnisette", "_headersForRequest:account:type:", true,
                                   (IMP)hook_acd_ams_ani_ihdrs, (IMP *)&orig_acd_ams_ani_ihdrs) ? 1 : 0;
        c += unixnu_swizzle_method("AMSAnisette", "_eraseProvisioningForType:account:", true,
                                   (IMP)hook_acd_ams_ani_erase, (IMP *)&orig_acd_ams_ani_erase) ? 1 : 0;
        c += unixnu_swizzle_method("AMSAnisette", "_syncMachineWithActionData:type:account:bag:", true,
                                   (IMP)hook_acd_ams_ani_sync, (IMP *)&orig_acd_ams_ani_sync) ? 1 : 0;
        if (objc_getClass("AMSAnisetteProvisionTask") != Nil) {
            c += unixnu_swizzle_method("AMSAnisetteProvisionTask", "_startProvisioningWithOutputSessionID:error:", false,
                                       (IMP)hook_acd_ams_prov_start, (IMP *)&orig_acd_ams_prov_start) ? 1 : 0;
            c += unixnu_swizzle_method("AMSAnisetteProvisionTask", "_processFinishProvisioningResult:sessionID:error:", false,
                                       (IMP)hook_acd_ams_prov_finish, (IMP *)&orig_acd_ams_prov_finish) ? 1 : 0;
        }
        if (c > 0) {
            done_ani = true;
            char buf[96];
            snprintf(buf, sizeof(buf), "accountsd AMSAnisette hooks installed (%d)", c);
            unixnu_diag_log(buf);
        }
    }
    if (!done_ams && objc_getClass("AMSURLSession") != Nil) {
        int c = 0;
        c += unixnu_swizzle_method("AMSURLSession",
                                   "createDataTaskWithRequest:signpostID:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:",
                                   false, (IMP)hook_acd_sess_create, (IMP *)&orig_acd_sess_create) ? 1 : 0;
        c += unixnu_swizzle_method("AMSDefaults", "enableRemoteSecuritySigning", true,
                                   (IMP)hook_acd_no_remote_signing, NULL) ? 1 : 0;
        c += unixnu_swizzle_method("AMSURLRequestEncoder", "enableRemoteSecuritySigning", false,
                                   (IMP)hook_acd_no_remote_signing, NULL) ? 1 : 0;
        c += unixnu_swizzle_method("AMSUserAgent", "_sharedComponentFairPlayDeviceType", false,
                                   (IMP)hook_acd_fp_devtype, NULL) ? 1 : 0;
        if (c > 0) {
            done_ams = true;
            char buf[96];
            snprintf(buf, sizeof(buf), "accountsd AMSURLSession/auth_native hooks installed (%d)", c);
            unixnu_diag_log(buf);
        }
    }
    if (!done_rp &&
        (objc_getClass("AMSDefaults") != Nil || objc_getClass("AMSURLProtocolHandler") != Nil)) {
        int c = 0;
        c += unixnu_swizzle_method("AMSDefaults", "reversePushEnabled", true,
                                   (IMP)hook_acd_reverse_push_disabled, NULL) ? 1 : 0;
        c += unixnu_swizzle_method("AMSURLProtocolHandler", "shouldEnableReversePushForTask:", false,
                                   (IMP)hook_acd_should_enable_rp, (IMP *)&orig_acd_should_enable_rp) ? 1 : 0;
        if (c > 0) {
            done_rp = true;
        }
    }
}

static void
unixnu_install_active_hooks(void)
{
    if (g_disabled) {
        return;
    }
    pthread_mutex_lock(&g_hook_mu);
    if (g_is_accountsd) {
        install_accountsd_hooks();
    }
    if (g_is_cdpd) {
        install_cdpd_hooks();
    }
    if (g_is_cloudd) {
        install_cloudd_hooks();
    }
    if (g_is_apsd) {
        install_apsd_hooks();
    }
    if (g_is_icloud_auth_client) {
        install_auth_hooks();
    }
    pthread_mutex_unlock(&g_hook_mu);
}

static void
unixnu_image_added(const struct mach_header *hdr, intptr_t slide)
{
    (void)hdr;
    (void)slide;
    if (g_disabled || __atomic_load_n(&g_in_add_image, __ATOMIC_ACQUIRE) != 0) {
        return;
    }
    if (g_is_accountsd) {
        __atomic_add_fetch(&g_acd_late_image_epoch, 1u, __ATOMIC_RELEASE);
    }
    unixnu_install_active_hooks();
}

__attribute__((constructor))
static void
unixnu_ios_auth_compat_init(void)
{
    const char *pn = getprogname();
    if (pn != NULL && *pn != '\0') {
        strlcpy(g_proc, pn, sizeof(g_proc));
    }
    const char *v = getenv("UNIXNU_AUTH_VERBOSE");
    g_verbose = (v != NULL && strcmp(v, "1") == 0);

    if (unixnu_check_disable_sentinel()) {
        g_disabled = true;
        return;
    }

    g_is_akd = (strcmp(g_proc, "akd") == 0);
    g_is_accountsd = (strcmp(g_proc, "accountsd") == 0);
    g_is_apsd = (strcmp(g_proc, "apsd") == 0);
    g_is_cdpd = (strcmp(g_proc, "cdpd") == 0);
    g_is_cloudd = (strcmp(g_proc, "cloudd") == 0);
    g_is_icloud_auth_client = g_is_akd ||
                              strcmp(g_proc, "accountsd") == 0 ||
                              strcmp(g_proc, "appleaccountd") == 0 ||
                              strcmp(g_proc, "Preferences") == 0 ||
                              strcmp(g_proc, "ind") == 0 ||
                              strcmp(g_proc, "familycircled") == 0;

    g_needs_kc_compat = g_is_icloud_auth_client || g_is_apsd || g_is_cdpd || g_is_cloudd ||
                        strcmp(g_proc, "bird") == 0 ||
                        strcmp(g_proc, "cloudphotod") == 0 ||
                        strcmp(g_proc, "photolibraryd") == 0 ||
                        strcmp(g_proc, "dataaccessd") == 0 ||
                        strcmp(g_proc, "calaccessd") == 0 ||
                        strcmp(g_proc, "com.apple.sbd") == 0 ||
                        strcmp(g_proc, "ProtectedCloudKeySyncing") == 0 ||
                        strcmp(g_proc, "fileproviderd") == 0 ||
                        strcmp(g_proc, "ckdiscretionaryd") == 0 ||
                        strcmp(g_proc, "identityservicesd") == 0 ||
                        strcmp(g_proc, "nsurlsessiond") == 0 ||
                        strcmp(g_proc, "appstored") == 0 ||
                        strcmp(g_proc, "AppStore") == 0 ||
                        strcmp(g_proc, "itunesstored") == 0;

    unixnu_install_active_hooks();
    if (g_is_cdpd || g_is_cloudd || g_is_apsd || g_is_icloud_auth_client) {
        __atomic_store_n(&g_in_add_image, 1, __ATOMIC_RELEASE);
        _dyld_register_func_for_add_image(unixnu_image_added);
        __atomic_store_n(&g_in_add_image, 0, __ATOMIC_RELEASE);
    }
}
