#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <dlfcn.h>
#include <execinfo.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

enum {
    CU_BLOCK_HAS_COPY_DISPOSE = (1 << 25),
    CU_BLOCK_HAS_SIGNATURE    = (1 << 30),
};

struct cu_block_descriptor_1 {
    uintptr_t reserved;
    uintptr_t size;
};

struct cu_block_layout {
    void *isa;
    volatile int32_t flags;
    int32_t reserved;
    void (*invoke)(void *, ...);
    struct cu_block_descriptor_1 *descriptor;
};

static NSMutableArray<NSString *> *gLogs = nil;
static BOOL gMenuLaunched = NO;
static BOOL gCloudHooksInstalled = NO;
static BOOL gGlobalHooksInstalled = NO;
static BOOL gRebindInstalled = NO;
static UIWindow *gFloatWin = nil;
static UIButton *gCopyBtn = nil;
static __thread int gInHook = 0;

__weak static id gOverlayView = nil;
__weak static id gFloatView = nil;
__weak static id gMenuObj = nil;
__weak static id gDrawObj = nil;
static void *gModuleControlPtr = NULL;

static void cu_updateButtonCount(void);
static void cu_forceUnlockUI(BOOL autoMode);

static void cu_log(NSString *msg) {
    if (!msg) return;
    @synchronized([NSObject class]) {
        if (!gLogs) gLogs = [NSMutableArray array];
        if (gLogs.count < 260) {
            [gLogs addObject:msg];
        }
    }
    NSLog(@"[CloudUnlocker] %@", msg);
    cu_updateButtonCount();
}

static BOOL cu_isCloudCaller(void) {
    void *frames[10];
    int cnt = backtrace(frames, 10);
    for (int i = 2; i < cnt; i++) {
        Dl_info info;
        if (dladdr(frames[i], &info) && info.dli_fname) {
            if (strstr(info.dli_fname, "/Cloud.framework/") != NULL) {
                return YES;
            }
        }
    }
    return NO;
}

static NSString *cu_callerTag(void) {
    void *frames[10];
    int cnt = backtrace(frames, 10);
    for (int i = 2; i < cnt; i++) {
        Dl_info info;
        if (dladdr(frames[i], &info) && info.dli_fname) {
            if (strncmp(info.dli_fname, "/System/", 8) == 0 ||
                strncmp(info.dli_fname, "/usr/lib/", 9) == 0) {
                continue;
            }
            const char *slash = strrchr(info.dli_fname, '/');
            const char *img = slash ? (slash + 1) : info.dli_fname;
            if (strstr(img, "CloudUnlocker") != NULL) continue;
            unsigned long off = (unsigned long)((uintptr_t)frames[i] - (uintptr_t)info.dli_fbase);
            return [NSString stringWithFormat:@"%s+0x%lx", img, off];
        }
    }
    return @"?";
}

// --- ۱. قلاب سطح C مخصوص Cloud.framework (شبکه و امضای رمزنگاری) ---

static int (*orig_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **) = NULL;
static int hk_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    if (!gInHook && node && cu_isCloudCaller()) {
        gInHook = 1;
        cu_log([NSString stringWithFormat:@"C-DNS [%@] %s:%s", cu_callerTag(), node, service ? service : "0"]);
        gInHook = 0;
    }
    return orig_getaddrinfo ? orig_getaddrinfo(node, service, hints, res) : EAI_FAIL;
}

static int (*orig_connect)(int, const struct sockaddr *, socklen_t) = NULL;
static int hk_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (!gInHook && addr && cu_isCloudCaller()) {
        gInHook = 1;
        char ip[INET6_ADDRSTRLEN] = {0};
        uint16_t port = 0;
        if (addr->sa_family == AF_INET) {
            const struct sockaddr_in *s4 = (const struct sockaddr_in *)addr;
            inet_ntop(AF_INET, &s4->sin_addr, ip, sizeof(ip));
            port = ntohs(s4->sin_port);
        } else if (addr->sa_family == AF_INET6) {
            const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)addr;
            inet_ntop(AF_INET6, &s6->sin6_addr, ip, sizeof(ip));
            port = ntohs(s6->sin6_port);
        }
        if (ip[0] != '\0') {
            cu_log([NSString stringWithFormat:@"C-CONN [%@] %s:%u", cu_callerTag(), ip, port]);
        }
        gInHook = 0;
    }
    return orig_connect ? orig_connect(sockfd, addr, addrlen) : -1;
}

static Boolean (*orig_SecKeyVerifySignature)(void *, CFStringRef, CFDataRef, CFDataRef, CFErrorRef *) = NULL;
static Boolean hk_SecKeyVerifySignature(void *key, CFStringRef algo, CFDataRef signedData, CFDataRef signature, CFErrorRef *error) {
    if (!gInHook && cu_isCloudCaller()) {
        gInHook = 1;
        cu_log([NSString stringWithFormat:@"Bypassed SecKeyVerifySignature [%@]", cu_callerTag()]);
        gInHook = 0;
        return true;
    }
    return orig_SecKeyVerifySignature ? orig_SecKeyVerifySignature(key, algo, signedData, signature, error) : false;
}

static bool (*orig_SecTrustEvaluateWithError)(void *, CFErrorRef *) = NULL;
static bool hk_SecTrustEvaluateWithError(void *trust, CFErrorRef *error) {
    if (!gInHook && cu_isCloudCaller()) {
        gInHook = 1;
        cu_log([NSString stringWithFormat:@"Bypassed SecTrustEvaluateWithError [%@]", cu_callerTag()]);
        gInHook = 0;
        return true;
    }
    return orig_SecTrustEvaluateWithError ? orig_SecTrustEvaluateWithError(trust, error) : false;
}

static OSStatus (*orig_SecTrustEvaluate)(void *, uint32_t *) = NULL;
static OSStatus hk_SecTrustEvaluate(void *trust, uint32_t *result) {
    if (!gInHook && cu_isCloudCaller()) {
        gInHook = 1;
        if (result) *result = 4; // kSecTrustResultProceed
        cu_log([NSString stringWithFormat:@"Bypassed SecTrustEvaluate [%@]", cu_callerTag()]);
        gInHook = 0;
        return 0;
    }
    return orig_SecTrustEvaluate ? orig_SecTrustEvaluate(trust, result) : -1;
}

static void cu_rebindSymbolsInCloud(void) {
    if (gRebindInstalled) return;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || strstr(name, "/Cloud.framework/") == NULL) continue;

        const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;

        const struct symtab_command *symtab_cmd = NULL;
        const struct dysymtab_command *dysymtab_cmd = NULL;
        uintptr_t linkedit_base = 0;

        const uint8_t *cmd_ptr = (const uint8_t *)(hdr + 1);
        for (uint32_t c = 0; c < hdr->ncmds; c++) {
            const struct load_command *lc = (const struct load_command *)cmd_ptr;
            if (lc->cmd == LC_SYMTAB) {
                symtab_cmd = (const struct symtab_command *)lc;
            } else if (lc->cmd == LC_DYSYMTAB) {
                dysymtab_cmd = (const struct dysymtab_command *)lc;
            } else if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                if (strcmp(seg->segname, "__LINKEDIT") == 0) {
                    linkedit_base = (uintptr_t)slide + seg->vmaddr - seg->fileoff;
                }
            }
            cmd_ptr += lc->cmdsize;
        }

        if (!symtab_cmd || !dysymtab_cmd || linkedit_base == 0) continue;

        const struct nlist_64 *symtab = (const struct nlist_64 *)(linkedit_base + symtab_cmd->symoff);
        const char *strtab = (const char *)(linkedit_base + symtab_cmd->stroff);
        const uint32_t *indirect_symtab = (const uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);

        if (!orig_getaddrinfo) orig_getaddrinfo = dlsym(RTLD_DEFAULT, "getaddrinfo");
        if (!orig_connect) orig_connect = dlsym(RTLD_DEFAULT, "connect");
        if (!orig_SecKeyVerifySignature) orig_SecKeyVerifySignature = dlsym(RTLD_DEFAULT, "SecKeyVerifySignature");
        if (!orig_SecTrustEvaluateWithError) orig_SecTrustEvaluateWithError = dlsym(RTLD_DEFAULT, "SecTrustEvaluateWithError");
        if (!orig_SecTrustEvaluate) orig_SecTrustEvaluate = dlsym(RTLD_DEFAULT, "SecTrustEvaluate");

        int reboundCount = 0;
        cmd_ptr = (const uint8_t *)(hdr + 1);
        for (uint32_t c = 0; c < hdr->ncmds; c++) {
            const struct load_command *lc = (const struct load_command *)cmd_ptr;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                BOOL isData = (strcmp(seg->segname, "__DATA") == 0);
                BOOL isDataConst = (strcmp(seg->segname, "__DATA_CONST") == 0);
                if (isData || isDataConst) {
                    const struct section_64 *sects = (const struct section_64 *)(seg + 1);
                    for (uint32_t s = 0; s < seg->nsects; s++) {
                        uint32_t stype = sects[s].flags & SECTION_TYPE;
                        if (stype != S_LAZY_SYMBOL_POINTERS && stype != S_NON_LAZY_SYMBOL_POINTERS) continue;

                        const uint32_t *ind_indices = indirect_symtab + sects[s].reserved1;
                        void **bindings = (void **)((uintptr_t)slide + sects[s].addr);
                        size_t nbind = sects[s].size / sizeof(void *);

                        for (size_t j = 0; j < nbind; j++) {
                            uint32_t sym_idx = ind_indices[j];
                            if (sym_idx == INDIRECT_SYMBOL_ABS || sym_idx == INDIRECT_SYMBOL_LOCAL ||
                                sym_idx == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
                            if (sym_idx >= symtab_cmd->nsyms) continue;

                            uint32_t strx = symtab[sym_idx].n_un.n_strx;
                            if (strx >= symtab_cmd->strsize) continue;
                            const char *sname = strtab + strx;

                            void *replacement = NULL;
                            if (strcmp(sname, "_getaddrinfo") == 0 && orig_getaddrinfo) replacement = (void *)hk_getaddrinfo;
                            else if (strcmp(sname, "_connect") == 0 && orig_connect) replacement = (void *)hk_connect;
                            else if (strcmp(sname, "_SecKeyVerifySignature") == 0 && orig_SecKeyVerifySignature) replacement = (void *)hk_SecKeyVerifySignature;
                            else if (strcmp(sname, "_SecTrustEvaluateWithError") == 0 && orig_SecTrustEvaluateWithError) replacement = (void *)hk_SecTrustEvaluateWithError;
                            else if (strcmp(sname, "_SecTrustEvaluate") == 0 && orig_SecTrustEvaluate) replacement = (void *)hk_SecTrustEvaluate;

                            if (replacement && bindings[j] != replacement) {
                                uintptr_t addr = (uintptr_t)&bindings[j];
                                uintptr_t page = addr & ~(uintptr_t)(vm_page_size - 1);
                                if (isData) {
                                    bindings[j] = replacement;
                                    reboundCount++;
                                } else {
                                    if (vm_protect(mach_task_self(), page, vm_page_size, FALSE, VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS) {
                                        bindings[j] = replacement;
                                        vm_protect(mach_task_self(), page, vm_page_size, FALSE, VM_PROT_READ);
                                        reboundCount++;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            cmd_ptr += lc->cmdsize;
        }
        gRebindInstalled = YES;
        cu_log([NSString stringWithFormat:@"Rebound %d C symbols in Cloud", reboundCount]);
        break;
    }
}

// --- ۲. اجرای امن بلاک منوی QEWAL56fyQbar2 ---

static const char *cu_getBlockSignature(id blockObj) {
    if (!blockObj) return NULL;
    struct cu_block_layout *layout = (__bridge struct cu_block_layout *)blockObj;
    if (!(layout->flags & CU_BLOCK_HAS_SIGNATURE) || !layout->descriptor) return NULL;
    uint8_t *desc = (uint8_t *)layout->descriptor;
    desc += sizeof(uintptr_t) * 2;
    if (layout->flags & CU_BLOCK_HAS_COPY_DISPOSE) desc += sizeof(void *) * 2;
    return *(const char **)desc;
}

static void cu_invokeMenuSafely(id menuBlock, const char *fromMethod) {
    cu_log([NSString stringWithFormat:@"QEWAL %s -> invoking menu", fromMethod]);
    if (!menuBlock) return;
    @synchronized([NSObject class]) {
        if (gMenuLaunched) return;
        gMenuLaunched = YES;
    }

    id menuCopy = [menuBlock copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        @try {
            const char *sig = cu_getBlockSignature(menuCopy);
            if (!sig) {
                ((void (^)(void))menuCopy)();
                return;
            }
            NSMethodSignature *ms = [NSMethodSignature signatureWithObjCTypes:sig];
            NSUInteger argCount = ms.numberOfArguments;
            if (argCount <= 1) {
                ((void (^)(void))menuCopy)();
            } else if (argCount == 2) {
                const char *t1 = [ms getArgumentTypeAtIndex:1];
                char c = t1 ? t1[0] : 'v';
                if (c == 'q' || c == 'Q' || c == 'l' || c == 'L') {
                    long long expTs = (long long)[[NSDate date] timeIntervalSince1970] + 31536000LL;
                    ((void (^)(long long))menuCopy)(expTs);
                } else if (c == 'i' || c == 'I') {
                    ((void (^)(int))menuCopy)(31536000);
                } else if (c == 'd') {
                    double expTs = [[NSDate date] timeIntervalSince1970] + 31536000.0;
                    ((void (^)(double))menuCopy)(expTs);
                } else if (c == 'B' || c == 'c') {
                    ((void (^)(BOOL))menuCopy)(YES);
                } else if (c == '@') {
                    NSNumber *expNum = @((long long)[[NSDate date] timeIntervalSince1970] + 31536000LL);
                    @try {
                        ((void (^)(id))menuCopy)(@{
                            @"exp": expNum, @"expires": expNum, @"expire": expNum,
                            @"expiration": expNum, @"remaining": @(31536000),
                            @"valid": @YES, @"success": @YES, @"status": @"ok", @"key": @"LIFETIME"
                        });
                    } @catch (NSException *ex) {
                        ((void (^)(id))menuCopy)(@"Lifetime");
                    }
                } else {
                    ((void (^)(void))menuCopy)();
                }
            } else {
                ((void (^)(void))menuCopy)();
            }
            cu_log(@"Menu block executed!");
        } @catch (NSException *e) {
            cu_log([NSString stringWithFormat:@"Menu block error: %@", e]);
        }
    });
}

static void hook_entry4(id self, SEL _cmd, id a1, id a2, id a3, id menu) { cu_invokeMenuSafely(menu, sel_getName(_cmd)); }
static void hook_ui6(id self, SEL _cmd, id a1, id a2, id a3, id a4, id menu, id msg) { cu_invokeMenuSafely(menu, sel_getName(_cmd)); }
static void hook_flow6(id self, SEL _cmd, id a1, id a2, id a3, id a4, id a5, id menu) { cu_invokeMenuSafely(menu, sel_getName(_cmd)); }
static void hook_retry7(id self, SEL _cmd, id a1, unsigned long long att, unsigned long long gen, id ver, id name, id sch, id menu) { cu_invokeMenuSafely(menu, sel_getName(_cmd)); }
static void hook_heartbeat(id self, SEL _cmd, id a1, unsigned long long c, unsigned long long q, unsigned long long g, id name, id ver, double d) {}
static void hook_noop4(id self, SEL _cmd, id a1, id a2, id a3, unsigned long long a4) {}

// --- ۳. هوک کنترلرهای منو، ESP و ModuleControl ---

static void cu_activateModuleControl(void *mc) {
    if (!mc) return;
    gModuleControlPtr = mc;
    uint8_t *flag = (uint8_t *)mc;
    if (*flag == 0) {
        *flag = 1;
        cu_log([NSString stringWithFormat:@"ModuleControl %p forced active=1", mc]);
    }
}

static void cu_setLifetimeText(id self) {
    gMenuObj = self;
    SEL setSel = NSSelectorFromString(@"setFormattedTimeString:");
    if ([self respondsToSelector:setSel]) {
        ((void (*)(id, SEL, id))objc_msgSend)(self, setSel, @"Lifetime");
    }
}

static void hook_stc(id self, SEL _cmd) { cu_setLifetimeText(self); }
static void hook_uc(id self, SEL _cmd) { cu_setLifetimeText(self); }
static NSString *hook_ftfs(id self, SEL _cmd, long long sec) { return @"Lifetime"; }
static NSString *hook_formattedTime(id self, SEL _cmd) { return @"Lifetime"; }

typedef void (*SetMCIMP)(id, SEL, void *);
static SetMCIMP gOrigOverlaySetMC = NULL, gOrigFloatSetMC = NULL, gOrigMenuSetMC = NULL, gOrigDrawSetMC = NULL;

static void hk_overlaySetMC(id self, SEL _cmd, void *mc) {
    gOverlayView = self;
    cu_activateModuleControl(mc);
    if (gOrigOverlaySetMC) gOrigOverlaySetMC(self, _cmd, mc);
}
static void hk_floatSetMC(id self, SEL _cmd, void *mc) {
    gFloatView = self;
    cu_activateModuleControl(mc);
    if (gOrigFloatSetMC) gOrigFloatSetMC(self, _cmd, mc);
}
static void hk_menuSetMC(id self, SEL _cmd, void *mc) {
    gMenuObj = self;
    cu_activateModuleControl(mc);
    if (gOrigMenuSetMC) gOrigMenuSetMC(self, _cmd, mc);
}
static void hk_drawSetMC(id self, SEL _cmd, void *mc) {
    gDrawObj = self;
    cu_activateModuleControl(mc);
    if (gOrigDrawSetMC) gOrigDrawSetMC(self, _cmd, mc);
}

// --- ۴. شکار پنجره قفل SpooLib (lvl=4000) و آزادسازی خودکار ---

typedef void (*SetLevelIMP)(id, SEL, UIWindowLevel);
static SetLevelIMP gOrigSetLevel = NULL;

static void hk_setLevel(id self, SEL _cmd, UIWindowLevel level) {
    if (gOrigSetLevel) gOrigSetLevel(self, _cmd, level);
    if (gInHook || self == gFloatWin) return;
    if (level >= 2000.0 && level < 99999.0) {
        gInHook = 1;
        cu_log([NSString stringWithFormat:@"Blocker Window lvl=%.0f [%@]", level, cu_callerTag()]);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            cu_forceUnlockUI(YES);
        });
        gInHook = 0;
    }
}

// --- ۵. نصب هوک‌ها ---

static void replaceClassMethod(Class cls, NSString *selName, IMP newImp) {
    Method m = class_getClassMethod(cls, NSSelectorFromString(selName));
    if (m) method_setImplementation(m, newImp);
}

static void replaceInstanceMethod(Class cls, NSString *selName, IMP newImp) {
    Method m = class_getInstanceMethod(cls, NSSelectorFromString(selName));
    if (m) method_setImplementation(m, newImp);
}

static void hookSetMC(Class cls, SetMCIMP *origOut, IMP repl) {
    if (!cls) return;
    Method m = class_getInstanceMethod(cls, NSSelectorFromString(@"setModuleControl:"));
    if (m && method_getImplementation(m) != repl) {
        *origOut = (SetMCIMP)method_getImplementation(m);
        method_setImplementation(m, repl);
    }
}

static void installGlobalHooks(void) {
    @synchronized([NSObject class]) {
        if (gGlobalHooksInstalled) return;
        Method mLvl = class_getInstanceMethod([UIWindow class], @selector(setWindowLevel:));
        if (mLvl) {
            gOrigSetLevel = (SetLevelIMP)method_getImplementation(mLvl);
            method_setImplementation(mLvl, (IMP)hk_setLevel);
        }
        gGlobalHooksInstalled = YES;
    }
}

static void installCloudHooks(const char *stage) {
    cu_rebindSymbolsInCloud();
    @synchronized([NSObject class]) {
        if (gCloudHooksInstalled) return;

        Class authCls = NSClassFromString(@"QEWAL56fyQbar2");
        if (!authCls) return;

        replaceClassMethod(authCls, @"dPRUdVYxq8kyGC:name:scheme:menu:", (IMP)hook_entry4);
        replaceClassMethod(authCls, @"xiIv0Vk24VHm5z:name:scheme:menu:", (IMP)hook_entry4);
        replaceClassMethod(authCls, @"kw2HGmEu3kKAKt:version:name:scheme:menu:message:", (IMP)hook_ui6);
        replaceClassMethod(authCls, @"xwlJCfUyuttHOY:version:name:scheme:menu:message:", (IMP)hook_ui6);
        replaceClassMethod(authCls, @"mNZjDft5jrt8tZ:enrollment:version:name:scheme:menu:", (IMP)hook_flow6);
        replaceClassMethod(authCls, @"qa5okOF4gzFd8I:udid:version:name:scheme:menu:", (IMP)hook_flow6);
        replaceClassMethod(authCls, @"bToUwj3yhBoFLp:attempt:generation:version:name:scheme:menu:", (IMP)hook_retry7);
        replaceClassMethod(authCls, @"zjw5Q9ndniMrUx:counter:qJTziyPSkyO07u:generation:name:version:delay:", (IMP)hook_heartbeat);
        replaceClassMethod(authCls, @"qtVPjuVWv4PgYk:name:version:eGlgkDNDQRa5Bj:", (IMP)hook_noop4);

        Class menuCls = NSClassFromString(@"sub_107F");
        if (menuCls) {
            replaceInstanceMethod(menuCls, @"stc", (IMP)hook_stc);
            replaceInstanceMethod(menuCls, @"uc", (IMP)hook_uc);
            replaceInstanceMethod(menuCls, @"ftfs:", (IMP)hook_ftfs);
            replaceInstanceMethod(menuCls, @"formattedTimeString", (IMP)hook_formattedTime);
            hookSetMC(menuCls, &gOrigMenuSetMC, (IMP)hk_menuSetMC);
        }

        hookSetMC(NSClassFromString(@"sub_1A42"), &gOrigDrawSetMC, (IMP)hk_drawSetMC);
        hookSetMC(NSClassFromString(@"OverlayView"), &gOrigOverlaySetMC, (IMP)hk_overlaySetMC);
        hookSetMC(NSClassFromString(@"FloatView"), &gOrigFloatSetMC, (IMP)hk_floatSetMC);

        gCloudHooksInstalled = YES;
        cu_log([NSString stringWithFormat:@"All-in-One hooks active @ %s", stage]);
    }
}

static void onImageAdded(const struct mach_header *mh, intptr_t vmaddr_slide) {
    Dl_info info;
    if (dladdr(mh, &info) && info.dli_fname && strstr(info.dli_fname, "/Cloud.framework/") != NULL) {
        installCloudHooks("dyld_add_image");
    }
}

// --- ۶. اسکنر کامل باینری، دکمه‌ها و باز کردن اجباری منو ---

static void cu_scanCloudStrings(NSMutableString *rep) {
    [rep appendString:@"=== CLOUD EMBEDDED URLS / SPOO ===\n"];
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || strstr(name, "/Cloud.framework/") == NULL) continue;
        const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) break;

        const uint8_t *cmd_ptr = (const uint8_t *)(hdr + 1);
        int hits = 0;
        for (uint32_t c = 0; c < hdr->ncmds; c++) {
            const struct load_command *lc = (const struct load_command *)cmd_ptr;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                if (strcmp(seg->segname, "__TEXT") == 0) {
                    const struct section_64 *sects = (const struct section_64 *)(seg + 1);
                    for (uint32_t s = 0; s < seg->nsects; s++) {
                        if (strcmp(sects[s].sectname, "__cstring") != 0) continue;
                        const char *p = (const char *)((uintptr_t)slide + sects[s].addr);
                        const char *end = p + sects[s].size;
                        while (p < end && hits < 35) {
                            size_t len = strnlen(p, (size_t)(end - p));
                            if (len >= 8 && len < 220) {
                                if (strstr(p, "http://") || strstr(p, "https://") ||
                                    strstr(p, "verified") || strstr(p, "Spoo")) {
                                    [rep appendFormat:@"  str: %s\n", p];
                                    hits++;
                                }
                            }
                            p += len + 1;
                        }
                    }
                }
            }
            cmd_ptr += lc->cmdsize;
        }
        break;
    }
}

static void cu_inspectViews(UIView *v, int depth, NSMutableString *outStr) {
    if (!v || depth > 10) return;
    const char *clsName = object_getClassName(v);
    if (strcmp(clsName, "OverlayView") == 0) gOverlayView = v;
    if (strcmp(clsName, "FloatView") == 0) gFloatView = v;

    if ([v isKindOfClass:[UILabel class]]) {
        NSString *t = ((UILabel *)v).text;
        if (t.length > 0) [outStr appendFormat:@"  Label(%s): %@\n", clsName, t];
    } else if ([v isKindOfClass:[UIButton class]]) {
        UIButton *b = (UIButton *)v;
        NSString *t = [b currentTitle];
        if (t.length > 0) [outStr appendFormat:@"  Button(%s): %@\n", clsName, t];
        for (id tgt in b.allTargets) {
            NSArray<NSString *> *acts = [b actionsForTarget:tgt forControlEvent:UIControlEventTouchUpInside];
            [outStr appendFormat:@"    Target(%s @ %p) actions=%@\n", object_getClassName(tgt), tgt, acts];
        }
    }
    for (UIView *sub in v.subviews) {
        cu_inspectViews(sub, depth + 1, outStr);
    }
}

static NSString *cu_buildFullReport(void) {
    NSMutableString *rep = [NSMutableString stringWithString:@"=== CU ALL-IN-ONE REPORT ===\n"];
    @synchronized([NSObject class]) {
        [rep appendFormat:@"hooks=%d rebind=%d menu=%d mc=%p overlay=%p float=%p\n",
            gCloudHooksInstalled, gRebindInstalled, gMenuLaunched,
            gModuleControlPtr, (__bridge void *)gOverlayView, (__bridge void *)gFloatView];
        for (NSString *line in gLogs) {
            [rep appendFormat:@"%@\n", line];
        }
    }
    [rep appendString:@"=== WINDOWS & TARGETS ===\n"];
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                if (w == gFloatWin) continue;
                UIViewController *vc = w.rootViewController;
                while (vc.presentedViewController) vc = vc.presentedViewController;
                [rep appendFormat:@"Win(%s) lvl=%.0f hid=%d topVC=%s\n",
                    object_getClassName(w), w.windowLevel, w.hidden, vc ? object_getClassName(vc) : "nil"];
                cu_inspectViews(w, 0, rep);
            }
        }
    }
    cu_scanCloudStrings(rep);
    return rep;
}

static void cu_forceUnlockUI(BOOL autoMode) {
    int hidWin = 0;
    UIWindow *mainWin = nil;
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                if (w == gFloatWin) continue;
                if (w.windowLevel >= 2000.0 && !w.hidden) {
                    w.hidden = YES;
                    w.userInteractionEnabled = NO;
                    hidWin++;
                } else if (!w.hidden && w.windowLevel < 100.0) {
                    mainWin = w;
                }
            }
        }
    }

    if (gModuleControlPtr) {
        cu_activateModuleControl(gModuleControlPtr);
    }

    if (gFloatView) {
        UIView *fv = (UIView *)gFloatView;
        fv.hidden = NO;
        if (!fv.superview && mainWin) [mainWin addSubview:fv];
        SEL clickSel = NSSelectorFromString(@"iconOnClick");
        if ([fv respondsToSelector:clickSel]) {
            ((void (*)(id, SEL))objc_msgSend)(fv, clickSel);
        }
    }

    if (gOverlayView) {
        UIView *ov = (UIView *)gOverlayView;
        ov.hidden = NO;
        if (!ov.superview && mainWin) [mainWin addSubview:ov];
        SEL openSel = NSSelectorFromString(@"openMenu:");
        if ([ov respondsToSelector:openSel]) {
            ((void (*)(id, SEL, id))objc_msgSend)(ov, openSel, nil);
        }
    }

    if (!autoMode || hidWin > 0) {
        cu_log([NSString stringWithFormat:@"UnlockUI(auto=%d): hidWin=%d overlay=%p float=%p mc=%p",
            autoMode, hidWin, (__bridge void *)gOverlayView, (__bridge void *)gFloatView, gModuleControlPtr]);
        [UIPasteboard generalPasteboard].string = cu_buildFullReport();
    }
}

// --- ۷. نوار شناور ۳ دکمه‌ای ---

static void cu_updateButtonCount(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gCopyBtn) return;
        NSUInteger c = 0;
        @synchronized([NSObject class]) { c = gLogs.count; }
        [gCopyBtn setTitle:[NSString stringWithFormat:@"Copy (%lu)", (unsigned long)c] forState:UIControlStateNormal];
    });
}

@interface CUControlVC : UIViewController
@end

@implementation CUControlVC
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor clearColor];

    UIButton *copyBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    copyBtn.frame = CGRectMake(0, 0, 96, 32);
    copyBtn.backgroundColor = [UIColor colorWithRed:0.10 green:0.48 blue:0.95 alpha:0.92];
    copyBtn.layer.cornerRadius = 8;
    [copyBtn setTitle:@"Copy All" forState:UIControlStateNormal];
    [copyBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    copyBtn.titleLabel.font = [UIFont boldSystemFontOfSize:12];
    [copyBtn addTarget:self action:@selector(onCopy:) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:copyBtn];
    gCopyBtn = copyBtn;

    UIButton *unlockBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    unlockBtn.frame = CGRectMake(100, 0, 68, 32);
    unlockBtn.backgroundColor = [UIColor colorWithRed:0.15 green:0.72 blue:0.35 alpha:0.92];
    unlockBtn.layer.cornerRadius = 8;
    [unlockBtn setTitle:@"Unlock" forState:UIControlStateNormal];
    [unlockBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    unlockBtn.titleLabel.font = [UIFont boldSystemFontOfSize:12];
    [unlockBtn addTarget:self action:@selector(onUnlock:) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:unlockBtn];

    UIButton *hideBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    hideBtn.frame = CGRectMake(172, 0, 52, 32);
    hideBtn.backgroundColor = [UIColor colorWithWhite:0.18 alpha:0.88];
    hideBtn.layer.cornerRadius = 8;
    [hideBtn setTitle:@"Hide" forState:UIControlStateNormal];
    [hideBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    hideBtn.titleLabel.font = [UIFont boldSystemFontOfSize:12];
    [hideBtn addTarget:self action:@selector(onHide:) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:hideBtn];

    cu_updateButtonCount();
}

- (void)onCopy:(UIButton *)sender {
    [UIPasteboard generalPasteboard].string = cu_buildFullReport();
    [sender setTitle:@"Copied!" forState:UIControlStateNormal];
}

- (void)onUnlock:(UIButton *)sender {
    cu_forceUnlockUI(NO);
    [sender setTitle:@"Done" forState:UIControlStateNormal];
}

- (void)onHide:(UIButton *)sender {
    if (gFloatWin) gFloatWin.hidden = YES;
}
@end

static void cu_setupOverlay(int attempt) {
    if (gFloatWin) {
        gFloatWin.windowLevel = 100000.0;
        gFloatWin.hidden = NO;
        return;
    }

    UIWindowScene *targetScene = nil;
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            UIWindowScene *ws = (UIWindowScene *)scene;
            targetScene = ws;
            if (ws.activationState == UISceneActivationStateForegroundActive) break;
        }
    }

    if (!targetScene) {
        if (attempt < 15) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                cu_setupOverlay(attempt + 1);
            });
        }
        return;
    }

    UIWindow *win = [[UIWindow alloc] initWithWindowScene:targetScene];
    win.frame = CGRectMake(16, 44, 224, 32);
    win.windowLevel = 100000.0;
    win.backgroundColor = [UIColor clearColor];
    win.rootViewController = [[CUControlVC alloc] init];
    win.hidden = NO;
    gFloatWin = win;
}

@interface CUEarlyLoader : NSObject
@end

@implementation CUEarlyLoader
+ (void)load {
    @autoreleasepool {
        installGlobalHooks();
        _dyld_register_func_for_add_image(onImageAdded);
        installCloudHooks("+load");
    }
}
@end

__attribute__((constructor))
static void cu_init(void) {
    installGlobalHooks();
    installCloudHooks("constructor");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        cu_setupOverlay(0);
    });
}
