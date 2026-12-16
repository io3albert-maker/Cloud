#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <stdint.h>
#include <stdbool.h>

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

static BOOL gHooksInstalled = NO;
static BOOL gMenuLaunched = NO;

static const char *cu_getBlockSignature(id blockObj) {
    if (!blockObj) return NULL;
    struct cu_block_layout *layout = (__bridge struct cu_block_layout *)blockObj;
    if (!(layout->flags & CU_BLOCK_HAS_SIGNATURE) || !layout->descriptor) {
        return NULL;
    }
    uint8_t *desc = (uint8_t *)layout->descriptor;
    desc += sizeof(uintptr_t) * 2;
    if (layout->flags & CU_BLOCK_HAS_COPY_DISPOSE) {
        desc += sizeof(void *) * 2;
    }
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
                            @"exp": expNum,
                            @"expires": expNum,
                            @"expire": expNum,
                            @"expiration": expNum,
                            @"remaining": @(31536000),
                            @"valid": @YES,
                            @"success": @YES,
                            @"status": @"ok",
                            @"key": @"LIFETIME"
                        });
                    } @catch (NSException *ex) {
                        ((void (^)(id))menuCopy)(@"Lifetime");
                    }
                } else {
                    ((void (^)(void))menuCopy)();
                }
            } else if (argCount == 3) {
                const char *t1 = [ms getArgumentTypeAtIndex:1];
                char c1 = t1 ? t1[0] : 'v';
                if (c1 == 'B' || c1 == 'c') {
                    ((void (^)(BOOL, id))menuCopy)(YES, nil);
                } else {
                    ((void (^)(id, id))menuCopy)(@"Lifetime", nil);
                }
            } else {
                ((void (^)(void))menuCopy)();
            }
        } @catch (NSException *e) {
            NSLog(@"[CloudUnlocker] menu invoke exception: %@", e);
        }
    });
}

// --- هوک‌های دقیق تمام متدهای ورود لایسنس در QEWAL56fyQbar2 ---

static void hook_entry4(id self, SEL _cmd, id a1, id a2, id a3, id menu) {
    cu_invokeMenuSafely(menu);
}

static void hook_ui6(id self, SEL _cmd, id a1, id a2, id a3, id a4, id menu, id msg) {
    cu_invokeMenuSafely(menu);
}

static void hook_flow6(id self, SEL _cmd, id a1, id a2, id a3, id a4, id a5, id menu) {
    cu_invokeMenuSafely(menu);
}

static void hook_retry7(id self, SEL _cmd, id a1, unsigned long long att, unsigned long long gen, id ver, id name, id sch, id menu) {
    cu_invokeMenuSafely(menu);
}

static void hook_heartbeat(id self, SEL _cmd, id a1, unsigned long long c, unsigned long long q, unsigned long long g, id name, id ver, double d) {
    // جلوگیری از قطع شدن منو توسط چک دوره‌ای پس‌زمینه
}

static void hook_noop4(id self, SEL _cmd, id a1, id a2, id a3, unsigned long long a4) {
    // جلوگیری از بستن سشن
}

// --- قفل کردن تایمر انقضا روی Lifetime و فعال‌سازی ModuleControl ---

static void cu_setLifetimeText(id self) {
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
static SetMCIMP gOrigOverlaySetMC = NULL;
static SetMCIMP gOrigFloatSetMC = NULL;
static SetMCIMP gOrigMenuSetMC = NULL;
static SetMCIMP gOrigDrawSetMC = NULL;

static void cu_enableMC(void *mc) {
    if (mc && *(uint8_t *)mc == 0) {
        *(uint8_t *)mc = 1;
    }
}

static void hk_overlaySetMC(id self, SEL _cmd, void *mc) {
    cu_enableMC(mc);
    if (gOrigOverlaySetMC) gOrigOverlaySetMC(self, _cmd, mc);
}

static void hk_floatSetMC(id self, SEL _cmd, void *mc) {
    cu_enableMC(mc);
    if (gOrigFloatSetMC) gOrigFloatSetMC(self, _cmd, mc);
}

static void hk_menuSetMC(id self, SEL _cmd, void *mc) {
    cu_enableMC(mc);
    if (gOrigMenuSetMC) gOrigMenuSetMC(self, _cmd, mc);
}

static void hk_drawSetMC(id self, SEL _cmd, void *mc) {
    cu_enableMC(mc);
    if (gOrigDrawSetMC) gOrigDrawSetMC(self, _cmd, mc);
}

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

static void installStealthBypass(void) {
    @synchronized([NSObject class]) {
        if (gHooksInstalled) return;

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

        gHooksInstalled = YES;
    }
}

static void cleanupBlockerIfPresent(void) {
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                if (w.windowLevel >= 2000.0 && !w.hidden) {
                    w.hidden = YES;
                    w.userInteractionEnabled = NO;
                }
            }
        }
    }
}

__attribute__((constructor))
static void cu_init(void) {
    installStealthBypass();

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        installStealthBypass();
    });

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        cleanupBlockerIfPresent();
    });
}
