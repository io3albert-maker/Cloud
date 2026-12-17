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

static BOOL gMenuLaunched = NO;
static BOOL gCloudHooksInstalled = NO;
static BOOL gGlobalHooksInstalled = NO;
static BOOL gRebindInstalled = NO;
static __thread int gInHook = 0;

__weak static id gOverlayView = nil;
__weak static id gFloatView = nil;
__weak static id gMenuObj = nil;
__weak static id gDrawObj = nil;
static void *gModuleControlPtr = NULL;

static void cu_forceUnlockUI(void);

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

// --- ۱. بایپس امضای رمزنگاری و گواهی داخل Cloud.framework ---

static Boolean (*orig_SecKeyVerifySignature)(void *, CFStringRef, CFDataRef, CFDataRef, CFErrorRef *) = NULL;
static Boolean hk_SecKeyVerifySignature(void *key, CFStringRef algo, CFDataRef signedData, CFDataRef signature, CFErrorRef *error) {
    if (!gInHook && cu_isCloudCaller()) {
        return true;
    }
    return orig_SecKeyVerifySignature ? orig_SecKeyVerifySignature(key, algo, signedData, signature, error) : false;
}

static bool (*orig_SecTrustEvaluateWithError)(void *, CFErrorRef *) = NULL;
static bool hk_SecTrustEvaluateWithError(void *trust, CFErrorRef *error) {
    if (!gInHook && cu_isCloudCaller()) {
        return true;
    }
    return orig_SecTrustEvaluateWithError ? orig_SecTrustEvaluateWithError(trust, error) : false;
}

static OSStatus (*orig_SecTrustEvaluate)(void *, uint32_t *) = NULL;
static OSStatus hk_SecTrustEvaluate(void *trust, uint32_t *result) {
    if (!gInHook && cu_isCloudCaller()) {
        if (result) *result = 4; // kSecTrustResultProceed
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

        if (!orig_SecKeyVerifySignature) orig_SecKeyVerifySignature = dlsym(RTLD_DEFAULT, "SecKeyVerifySignature");
        if (!orig_SecTrustEvaluateWithError) orig_SecTrustEvaluateWithError = dlsym(RTLD_DEFAULT, "SecTrustEvaluateWithError");
        if (!orig_SecTrustEvaluate) orig_SecTrustEvaluate = dlsym(RTLD_DEFAULT, "SecTrustEvaluate");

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
                            if (strcmp(sname, "_SecKeyVerifySignature") == 0 && orig_SecKeyVerifySignature) replacement = (void *)hk_SecKeyVerifySignature;
                            else if (strcmp(sname, "_SecTrustEvaluateWithError") == 0 && orig_SecTrustEvaluateWithError) replacement = (void *)hk_SecTrustEvaluateWithError;
                            else if (strcmp(sname, "_SecTrustEvaluate") == 0 && orig_SecTrustEvaluate) replacement = (void *)hk_SecTrustEvaluate;

                            if (replacement && bindings[j] != replacement) {
                                uintptr_t addr = (uintptr_t)&bindings[j];
                                uintptr_t page = addr & ~(uintptr_t)(vm_page_size - 1);
                                if (isData) {
                                    bindings[j] = replacement;
                                } else {
                                    if (vm_protect(mach_task_self(), page, vm_page_size, FALSE, VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS) {
                                        bindings[j] = replacement;
                                        vm_protect(mach_task_self(), page, vm_page_size, FALSE, VM_PROT_READ);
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

static void cu_invokeMenuSafely(id menuBlock) {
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
        } @catch (NSException *e) {
            // ignore
        }
    });
}

static void hook_entry4(id self, SEL _cmd, id a1, id a2, id a3, id menu) { cu_invokeMenuSafely(menu); }
static void hook_ui6(id self, SEL _cmd, id a1, id a2, id a3, id a4, id menu, id msg) { cu_invokeMenuSafely(menu); }
static void hook_flow6(id self, SEL _cmd, id a1, id a2, id a3, id a4, id a5, id menu) { cu_invokeMenuSafely(menu); }
static void hook_retry7(id self, SEL _cmd, id a1, unsigned long long att, unsigned long long gen, id ver, id name, id sch, id menu) { cu_invokeMenuSafely(menu); }
static void hook_heartbeat(id self, SEL _cmd, id a1, unsigned long long c, unsigned long long q, unsigned long long g, id name, id ver, double d) {}
static void hook_noop4(id self, SEL _cmd, id a1, id a2, id a3, unsigned long long a4) {}

// --- ۳. هوک کنترلرهای منو، ESP و ModuleControl ---

static void cu_activateModuleControl(void *mc) {
    if (!mc) return;
    gModuleControlPtr = mc;
    uint8_t *flag = (uint8_t *)mc;
    if (*flag == 0) {
        *flag = 1;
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

// --- ۴. مسدودسازی آنی پنجره قفل SpooLib (بدون مکث) ---

typedef void (*SetLevelIMP)(id, SEL, UIWindowLevel);
typedef void (*SetHiddenIMP)(id, SEL, BOOL);
typedef void (*MakeKeyIMP)(id, SEL);

static SetLevelIMP gOrigSetLevel = NULL;
static SetHiddenIMP gOrigSetHidden = NULL;
static MakeKeyIMP gOrigMakeKeyAndVisible = NULL;
static MakeKeyIMP gOrigMakeKeyWindow = NULL;

static BOOL cu_isBlockerLevel(UIWindowLevel level) {
    return (level >= 2500.0 && level < 99999.0);
}

static void cu_hideBlockerWindow(UIWindow *w) {
    if (!w) return;
    w.userInteractionEnabled = NO;
    w.alpha = 0.0;
    if (gOrigSetHidden) {
        gOrigSetHidden(w, @selector(setHidden:), YES);
    } else {
        w.hidden = YES;
    }
}

static void hk_setLevel(id self, SEL _cmd, UIWindowLevel level) {
    if (gOrigSetLevel) gOrigSetLevel(self, _cmd, level);
    if (gInHook) return;
    if (cu_isBlockerLevel(level)) {
        gInHook = 1;
        cu_hideBlockerWindow((UIWindow *)self);
        dispatch_async(dispatch_get_main_queue(), ^{
            cu_forceUnlockUI();
        });
        gInHook = 0;
    }
}

static void hk_setHidden(id self, SEL _cmd, BOOL hidden) {
    UIWindow *w = (UIWindow *)self;
    if (!hidden && !gInHook && cu_isBlockerLevel(w.windowLevel)) {
        gInHook = 1;
        cu_hideBlockerWindow(w);
        gInHook = 0;
        return;
    }
    if (gOrigSetHidden) gOrigSetHidden(self, _cmd, hidden);
}

static void hk_makeKeyAndVisible(id self, SEL _cmd) {
    UIWindow *w = (UIWindow *)self;
    if (!gInHook && cu_isBlockerLevel(w.windowLevel)) {
        gInHook = 1;
        cu_hideBlockerWindow(w);
        gInHook = 0;
        return;
    }
    if (gOrigMakeKeyAndVisible) gOrigMakeKeyAndVisible(self, _cmd);
}

static void hk_makeKeyWindow(id self, SEL _cmd) {
    UIWindow *w = (UIWindow *)self;
    if (!gInHook && cu_isBlockerLevel(w.windowLevel)) {
        gInHook = 1;
        cu_hideBlockerWindow(w);
        gInHook = 0;
        return;
    }
    if (gOrigMakeKeyWindow) gOrigMakeKeyWindow(self, _cmd);
}

static void cu_forceUnlockUI(void) {
    UIWindow *mainWin = nil;
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                if (cu_isBlockerLevel(w.windowLevel)) {
                    cu_hideBlockerWindow(w);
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
        Class winCls = [UIWindow class];

        Method mLvl = class_getInstanceMethod(winCls, @selector(setWindowLevel:));
        if (mLvl) {
            gOrigSetLevel = (SetLevelIMP)method_getImplementation(mLvl);
            method_setImplementation(mLvl, (IMP)hk_setLevel);
        }

        Method mHid = class_getInstanceMethod(winCls, @selector(setHidden:));
        if (mHid) {
            gOrigSetHidden = (SetHiddenIMP)method_getImplementation(mHid);
            method_setImplementation(mHid, (IMP)hk_setHidden);
        }

        Method mKeyVis = class_getInstanceMethod(winCls, @selector(makeKeyAndVisible));
        if (mKeyVis) {
            gOrigMakeKeyAndVisible = (MakeKeyIMP)method_getImplementation(mKeyVis);
            method_setImplementation(mKeyVis, (IMP)hk_makeKeyAndVisible);
        }

        Method mKey = class_getInstanceMethod(winCls, @selector(makeKeyWindow));
        if (mKey) {
            gOrigMakeKeyWindow = (MakeKeyIMP)method_getImplementation(mKey);
            method_setImplementation(mKey, (IMP)hk_makeKeyWindow);
        }

        gGlobalHooksInstalled = YES;
    }
}

static void installCloudHooks(void) {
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
    }
}

static void onImageAdded(const struct mach_header *mh, intptr_t vmaddr_slide) {
    Dl_info info;
    if (dladdr(mh, &info) && info.dli_fname && strstr(info.dli_fname, "/Cloud.framework/") != NULL) {
        installCloudHooks();
    }
}

@interface CUEarlyLoader : NSObject
@end

@implementation CUEarlyLoader
+ (void)load {
    @autoreleasepool {
        installGlobalHooks();
        _dyld_register_func_for_add_image(onImageAdded);
        installCloudHooks();
    }
}
@end

__attribute__((constructor))
static void cu_init(void) {
    installGlobalHooks();
    installCloudHooks();
}
