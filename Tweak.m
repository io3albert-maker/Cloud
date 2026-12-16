#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

typedef struct {
    double red;
    double green;
    double blue;
    double alpha;
} CUMTLClearColor;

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

static BOOL gWindowHooksInstalled = NO;
static BOOL gCloudHooksInstalled = NO;
static BOOL gMenuLaunched = NO;
static BOOL gManualBuilt = NO;
static UIWindow *gBarWin = nil;
static NSMutableArray<NSString *> *gLogs = nil;

static void *gSharedMC = NULL;
__weak static id gOverlayInst = nil;
__weak static id gFloatInst = nil;
__weak static id gMenuInst = nil;
__weak static id gDrawInst = nil;
static CFAbsoluteTime gLastIconClickTime = 0;

static void cu_toggleMenuState(BOOL forceOpen);

static void cu_log(NSString *msg) {
    if (!msg) return;
    @synchronized([NSObject class]) {
        if (!gLogs) gLogs = [NSMutableArray array];
        if (gLogs.count < 150) [gLogs addObject:msg];
    }
    NSLog(@"[CloudUnlocker] %@", msg);
}

static void *cu_ensureModuleControl(void *existing) {
    if (existing) {
        gSharedMC = existing;
    } else if (!gSharedMC) {
        gSharedMC = calloc(1, 512);
    }
    if (gSharedMC) {
        *(uint8_t *)gSharedMC = 1;
    }
    return gSharedMC;
}

// --- ۱. مسدودسازی پنجره سیاه SpooLib ---

typedef void (*SetLevelIMP)(id, SEL, UIWindowLevel);
typedef void (*SetHiddenIMP)(id, SEL, BOOL);
typedef void (*MakeKeyIMP)(id, SEL);

static SetLevelIMP gOrigSetLevel = NULL;
static SetHiddenIMP gOrigSetHidden = NULL;
static MakeKeyIMP gOrigMakeKey = NULL;

static BOOL cu_isBlockerWindow(id winObj) {
    if (!winObj || winObj == gBarWin) return NO;
    UIWindow *w = (UIWindow *)winObj;
    return (w.windowLevel >= 2000.0 && w.windowLevel < 99999.0);
}

static void hk_setLevel(id self, SEL _cmd, UIWindowLevel level) {
    if (gOrigSetLevel) gOrigSetLevel(self, _cmd, level);
    if (self != gBarWin && level >= 2000.0 && level < 99999.0) {
        UIWindow *w = (UIWindow *)self;
        w.userInteractionEnabled = NO;
        w.alpha = 0.0;
        if (gOrigSetHidden) gOrigSetHidden(w, @selector(setHidden:), YES);
    }
}

static void hk_setHidden(id self, SEL _cmd, BOOL hidden) {
    if (!hidden && cu_isBlockerWindow(self)) {
        UIWindow *w = (UIWindow *)self;
        w.userInteractionEnabled = NO;
        w.alpha = 0.0;
        if (gOrigSetHidden) gOrigSetHidden(w, _cmd, YES);
        return;
    }
    if (gOrigSetHidden) gOrigSetHidden(self, _cmd, hidden);
}

static void hk_makeKeyAndVisible(id self, SEL _cmd) {
    if (cu_isBlockerWindow(self)) {
        UIWindow *w = (UIWindow *)self;
        w.userInteractionEnabled = NO;
        w.alpha = 0.0;
        if (gOrigSetHidden) gOrigSetHidden(w, @selector(setHidden:), YES);
        return;
    }
    if (gOrigMakeKey) gOrigMakeKey(self, _cmd);
}

static void installWindowGuard(void) {
    @synchronized([NSObject class]) {
        if (gWindowHooksInstalled) return;
        Class winCls = [UIWindow class];

        Method mLvl = class_getInstanceMethod(winCls, @selector(setWindowLevel:));
        if (mLvl) { gOrigSetLevel = (SetLevelIMP)method_getImplementation(mLvl); method_setImplementation(mLvl, (IMP)hk_setLevel); }

        Method mHid = class_getInstanceMethod(winCls, @selector(setHidden:));
        if (mHid) { gOrigSetHidden = (SetHiddenIMP)method_getImplementation(mHid); method_setImplementation(mHid, (IMP)hk_setHidden); }

        Method mKey = class_getInstanceMethod(winCls, @selector(makeKeyAndVisible));
        if (mKey) { gOrigMakeKey = (MakeKeyIMP)method_getImplementation(mKey); method_setImplementation(mKey, (IMP)hk_makeKeyAndVisible); }

        gWindowHooksInstalled = YES;
    }
}

// --- ۲. بایپس کلاس لایسنس QEWAL56fyQbar2 ---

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
                    ((void (^)(long long))menuCopy)((long long)[[NSDate date] timeIntervalSince1970] + 31536000LL);
                } else if (c == 'i' || c == 'I') {
                    ((void (^)(int))menuCopy)(31536000);
                } else if (c == 'd') {
                    ((void (^)(double))menuCopy)([[NSDate date] timeIntervalSince1970] + 31536000.0);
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
            cu_log([NSString stringWithFormat:@"QEWAL menu exception: %@", e]);
        }
    });
}

static void hook_entry4(id self, SEL _cmd, id a1, id a2, id a3, id menu) { cu_invokeMenuSafely(menu); }
static void hook_ui6(id self, SEL _cmd, id a1, id a2, id a3, id a4, id menu, id msg) { cu_invokeMenuSafely(menu); }
static void hook_flow6(id self, SEL _cmd, id a1, id a2, id a3, id a4, id a5, id menu) { cu_invokeMenuSafely(menu); }
static void hook_retry7(id self, SEL _cmd, id a1, unsigned long long att, unsigned long long gen, id ver, id name, id sch, id menu) { cu_invokeMenuSafely(menu); }
static void hook_heartbeat(id self, SEL _cmd, id a1, unsigned long long c, unsigned long long q, unsigned long long g, id name, id ver, double d) {}
static void hook_noop4(id self, SEL _cmd, id a1, id a2, id a3, unsigned long long a4) {}

// --- ۳. هوک تایمر انقضا، ModuleControl و کلیک آیکون شناور ---

static void cu_setLifetimeText(id self) {
    gMenuInst = self;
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
    gOverlayInst = self;
    void *fixed = cu_ensureModuleControl(mc);
    if (gOrigOverlaySetMC) gOrigOverlaySetMC(self, _cmd, fixed);
}

static void hk_floatSetMC(id self, SEL _cmd, void *mc) {
    gFloatInst = self;
    void *fixed = cu_ensureModuleControl(mc);
    if (gOrigFloatSetMC) gOrigFloatSetMC(self, _cmd, fixed);
}

static void hk_menuSetMC(id self, SEL _cmd, void *mc) {
    gMenuInst = self;
    void *fixed = cu_ensureModuleControl(mc);
    if (gOrigMenuSetMC) gOrigMenuSetMC(self, _cmd, fixed);
}

static void hk_drawSetMC(id self, SEL _cmd, void *mc) {
    gDrawInst = self;
    void *fixed = cu_ensureModuleControl(mc);
    if (gOrigDrawSetMC) gOrigDrawSetMC(self, _cmd, fixed);
}

typedef void (*IconClickIMP)(id, SEL);
static IconClickIMP gOrigIconClick = NULL;

static void hk_iconOnClick(id self, SEL _cmd) {
    gLastIconClickTime = CFAbsoluteTimeGetCurrent();
    uint8_t before = gSharedMC ? *(uint8_t *)gSharedMC : 0;
    if (gOrigIconClick) gOrigIconClick(self, _cmd);
    uint8_t after = gSharedMC ? *(uint8_t *)gSharedMC : 0;
    if (gSharedMC && before == after) {
        *(uint8_t *)gSharedMC = (before == 0) ? 1 : 0;
    }
    cu_toggleMenuState(NO);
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

static void installCloudHooks(void) {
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

        Class floatCls = NSClassFromString(@"FloatView");
        if (floatCls) {
            Method mClick = class_getInstanceMethod(floatCls, NSSelectorFromString(@"iconOnClick"));
            if (mClick) {
                gOrigIconClick = (IconClickIMP)method_getImplementation(mClick);
                method_setImplementation(mClick, (IMP)hk_iconOnClick);
            }
            hookSetMC(floatCls, &gOrigFloatSetMC, (IMP)hk_floatSetMC);
        }

        hookSetMC(NSClassFromString(@"sub_1A42"), &gOrigDrawSetMC, (IMP)hk_drawSetMC);
        hookSetMC(NSClassFromString(@"OverlayView"), &gOrigOverlaySetMC, (IMP)hk_overlaySetMC);

        gCloudHooksInstalled = YES;
    }
}

// --- ۴. پیکربندی کامل Metal روی OverlayView و نمایش روی لایه اصلی بازی ---

static UIView *cu_findGameRootView(void) {
    UIWindow *best = nil;
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                if (w == gBarWin) continue;
                if (w.windowLevel >= 2000.0) {
                    w.userInteractionEnabled = NO;
                    w.alpha = 0.0;
                    if (gOrigSetHidden) gOrigSetHidden(w, @selector(setHidden:), YES);
                    continue;
                }
                if (!w.hidden && w.windowLevel < 100.0) {
                    if (!best || w.isKeyWindow) best = w;
                }
            }
        }
    }
    if (!best) return nil;
    return best.rootViewController.view ? best.rootViewController.view : best;
}

static void cu_configureOverlayMetal(id ov) {
    if (!ov) return;
    typedef id (*MTLCreateFn)(void);
    MTLCreateFn mtlCreate = (MTLCreateFn)dlsym(RTLD_DEFAULT, "MTLCreateSystemDefaultDevice");
    id mtlDev = mtlCreate ? mtlCreate() : nil;

    SEL devSel = NSSelectorFromString(@"device");
    SEL setDevSel = NSSelectorFromString(@"setDevice:");
    if (mtlDev && [ov respondsToSelector:devSel] && [ov respondsToSelector:setDevSel]) {
        id curDev = ((id (*)(id, SEL))objc_msgSend)(ov, devSel);
        if (!curDev) {
            ((void (*)(id, SEL, id))objc_msgSend)(ov, setDevSel, mtlDev);
        }
    }

    SEL delSel = NSSelectorFromString(@"delegate");
    SEL setDelSel = NSSelectorFromString(@"setDelegate:");
    if ([ov respondsToSelector:delSel] && [ov respondsToSelector:setDelSel]) {
        id curDel = ((id (*)(id, SEL))objc_msgSend)(ov, delSel);
        if (!curDel) {
            ((void (*)(id, SEL, id))objc_msgSend)(ov, setDelSel, ov);
        }
    }

    SEL fmtSel = NSSelectorFromString(@"setColorPixelFormat:");
    if ([ov respondsToSelector:fmtSel]) {
        ((void (*)(id, SEL, NSUInteger))objc_msgSend)(ov, fmtSel, 80); // MTLPixelFormatBGRA8Unorm
    }

    SEL fbSel = NSSelectorFromString(@"setFramebufferOnly:");
    if ([ov respondsToSelector:fbSel]) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(ov, fbSel, NO);
    }

    SEL clrSel = NSSelectorFromString(@"setClearColor:");
    if ([ov respondsToSelector:clrSel]) {
        CUMTLClearColor clearCol = { 0.0, 0.0, 0.0, 0.0 };
        ((void (*)(id, SEL, CUMTLClearColor))objc_msgSend)(ov, clrSel, clearCol);
    }

    SEL needsSel = NSSelectorFromString(@"setEnableSetNeedsDisplay:");
    if ([ov respondsToSelector:needsSel]) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(ov, needsSel, NO);
    }

    SEL pauseSel = NSSelectorFromString(@"setPaused:");
    if ([ov respondsToSelector:pauseSel]) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(ov, pauseSel, NO);
    }

    UIView *v = (UIView *)ov;
    v.opaque = NO;
    v.backgroundColor = [UIColor clearColor];
}

static void cu_toggleMenuState(BOOL forceOpen) {
    UIView *rootView = cu_findGameRootView();
    if (!rootView) return;

    if (gSharedMC && forceOpen) {
        *(uint8_t *)gSharedMC = 1;
    }

    BOOL isOpen = gSharedMC ? (*(uint8_t *)gSharedMC != 0) : YES;

    if (gOverlayInst) {
        UIView *ovView = (UIView *)gOverlayInst;
        ovView.frame = rootView.bounds;
        if (ovView.superview != rootView) {
            [rootView addSubview:ovView];
        }
        [rootView bringSubviewToFront:ovView];
        cu_configureOverlayMetal(gOverlayInst);
        ovView.hidden = NO;

        if (isOpen) {
            SEL openSel = NSSelectorFromString(@"openMenu:");
            if ([gOverlayInst respondsToSelector:openSel]) {
                ((void (*)(id, SEL, id))objc_msgSend)(gOverlayInst, openSel, gFloatInst);
            }
        }
    }

    if (gFloatInst) {
        UIView *fvView = (UIView *)gFloatInst;
        if (fvView.superview != rootView) {
            [rootView addSubview:fvView];
        }
        [rootView bringSubviewToFront:fvView];
        fvView.hidden = NO;
    }
}

@interface CUTapFallback : NSObject
- (void)handleCircleTap:(UITapGestureRecognizer *)gr;
@end

@implementation CUTapFallback
- (void)handleCircleTap:(UITapGestureRecognizer *)gr {
    if (CFAbsoluteTimeGetCurrent() - gLastIconClickTime < 0.25) return;
    if (gSharedMC) {
        *(uint8_t *)gSharedMC = (*(uint8_t *)gSharedMC == 0) ? 1 : 0;
    }
    cu_toggleMenuState(NO);
}
@end

static CUTapFallback *gTapFallback = nil;

static void cu_spawnMenuDirectlyIfNeeded(void) {
    installCloudHooks();
    UIView *rootView = cu_findGameRootView();
    if (!rootView) return;

    if (gOverlayInst && gFloatInst) {
        cu_toggleMenuState(NO);
        return;
    }

    if (gManualBuilt) return;

    Class overlayCls = NSClassFromString(@"OverlayView");
    Class floatCls   = NSClassFromString(@"FloatView");
    Class menuCls    = NSClassFromString(@"sub_107F");
    Class drawCls    = NSClassFromString(@"sub_1A42");
    if (!overlayCls || !floatCls) return;

    @try {
        void *mc = cu_ensureModuleControl(NULL);

        id menuObj = menuCls ? [[menuCls alloc] init] : nil;
        if (menuObj) {
            gMenuInst = menuObj;
            ((void (*)(id, SEL, void *))objc_msgSend)(menuObj, NSSelectorFromString(@"setModuleControl:"), mc);
            cu_setLifetimeText(menuObj);
        }

        id drawObj = drawCls ? [[drawCls alloc] init] : nil;
        if (drawObj) {
            gDrawInst = drawObj;
            ((void (*)(id, SEL, void *))objc_msgSend)(drawObj, NSSelectorFromString(@"setModuleControl:"), mc);
        }

        // استفاده مستقیم از initWithFrame: تا سازنده اصلی OverlayView اجرا شود
        id ov = [[overlayCls alloc] initWithFrame:rootView.bounds];
        if (ov) {
            gOverlayInst = ov;
            cu_configureOverlayMetal(ov);
            ((void (*)(id, SEL, void *))objc_msgSend)(ov, NSSelectorFromString(@"setModuleControl:"), mc);
            if (menuObj && [ov respondsToSelector:NSSelectorFromString(@"setMenuWindow:")]) {
                ((void (*)(id, SEL, id))objc_msgSend)(ov, NSSelectorFromString(@"setMenuWindow:"), menuObj);
            }
            if (drawObj && [ov respondsToSelector:NSSelectorFromString(@"setDrawWindow:")]) {
                ((void (*)(id, SEL, id))objc_msgSend)(ov, NSSelectorFromString(@"setDrawWindow:"), drawObj);
            }

            UIView *ovView = (UIView *)ov;
            ovView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
            [rootView addSubview:ovView];

            SEL openSel = NSSelectorFromString(@"openMenu:");
            if ([ov respondsToSelector:openSel]) {
                ((void (*)(id, SEL, id))objc_msgSend)(ov, openSel, nil);
            }
        }

        id fv = [floatCls alloc];
        SEL initFV = NSSelectorFromString(@"initWithFrame::");
        CGRect fRect = CGRectMake(55, 110, 48, 48);
        if ([fv respondsToSelector:initFV]) {
            fv = ((id (*)(id, SEL, CGRect, void *))objc_msgSend)(fv, initFV, fRect, mc);
        } else {
            fv = [(UIView *)fv initWithFrame:fRect];
            if ([fv respondsToSelector:NSSelectorFromString(@"setModuleControl:")]) {
                ((void (*)(id, SEL, void *))objc_msgSend)(fv, NSSelectorFromString(@"setModuleControl:"), mc);
            }
        }

        if (fv) {
            gFloatInst = fv;
            UIView *fvView = (UIView *)fv;
            gTapFallback = [[CUTapFallback alloc] init];
            UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:gTapFallback action:@selector(handleCircleTap:)];
            tap.cancelsTouchesInView = NO;
            [fvView addGestureRecognizer:tap];
            [rootView addSubview:fvView];
        }

        gManualBuilt = YES;
        cu_log([NSString stringWithFormat:@"Spawned on rootView=%s ov=%p fv=%p",
            object_getClassName(rootView), (__bridge void *)ov, (__bridge void *)fv]);
    } @catch (NSException *ex) {
        cu_log([NSString stringWithFormat:@"Spawn exception: %@", ex]);
    }
}

// --- ۵. دکمه کنترل کوچک بالا سمت چپ (Menu + Log) ---

static NSString *cu_buildDiag(void) {
    NSMutableString *rep = [NSMutableString stringWithString:@"=== CU MENU DIAG ===\n"];
    UIView *ov = (UIView *)gOverlayInst;
    id dev = (ov && [ov respondsToSelector:NSSelectorFromString(@"device")]) ? ((id (*)(id, SEL))objc_msgSend)(ov, NSSelectorFromString(@"device")) : nil;
    id del = (ov && [ov respondsToSelector:NSSelectorFromString(@"delegate")]) ? ((id (*)(id, SEL))objc_msgSend)(ov, NSSelectorFromString(@"delegate")) : nil;
    [rep appendFormat:@"ov=%p frame=%@ super=%s dev=%p del=%p mc=%p mc[0]=%d\n",
        (__bridge void *)ov,
        ov ? NSStringFromCGRect(ov.frame) : @"nil",
        ov.superview ? object_getClassName(ov.superview) : "nil",
        (__bridge void *)dev, (__bridge void *)del,
        gSharedMC, gSharedMC ? *(uint8_t *)gSharedMC : -1];
    @synchronized([NSObject class]) {
        for (NSString *l in gLogs) [rep appendFormat:@"%@\n", l];
    }
    return rep;
}

@interface CUMiniBarVC : UIViewController
@end

@implementation CUMiniBarVC
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor clearColor];

    UIButton *menuBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    menuBtn.frame = CGRectMake(0, 0, 52, 24);
    menuBtn.backgroundColor = [UIColor colorWithRed:0.15 green:0.65 blue:0.35 alpha:0.65];
    menuBtn.layer.cornerRadius = 6;
    [menuBtn setTitle:@"Menu" forState:UIControlStateNormal];
    [menuBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    menuBtn.titleLabel.font = [UIFont systemFontOfSize:11 weight:UIFontWeightBold];
    [menuBtn addTarget:self action:@selector(onMenuTap:) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:menuBtn];

    UIButton *logBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    logBtn.frame = CGRectMake(56, 0, 42, 24);
    logBtn.backgroundColor = [UIColor colorWithWhite:0.1 alpha:0.45];
    logBtn.layer.cornerRadius = 6;
    [logBtn setTitle:@"Log" forState:UIControlStateNormal];
    [logBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    logBtn.titleLabel.font = [UIFont systemFontOfSize:11 weight:UIFontWeightSemibold];
    [logBtn addTarget:self action:@selector(onLogTap:) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:logBtn];
}

- (void)onMenuTap:(UIButton *)sender {
    cu_spawnMenuDirectlyIfNeeded();
    if (gSharedMC) {
        *(uint8_t *)gSharedMC = (*(uint8_t *)gSharedMC == 0) ? 1 : 0;
    }
    cu_toggleMenuState(NO);
}

- (void)onLogTap:(UIButton *)sender {
    [UIPasteboard generalPasteboard].string = cu_buildDiag();
    [sender setTitle:@"OK" forState:UIControlStateNormal];
}
@end

static void cu_setupMiniBar(void) {
    if (gBarWin) return;
    UIWindowScene *targetScene = nil;
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            targetScene = (UIWindowScene *)scene;
            if (targetScene.activationState == UISceneActivationStateForegroundActive) break;
        }
    }
    if (!targetScene) return;
    UIWindow *win = [[UIWindow alloc] initWithWindowScene:targetScene];
    win.frame = CGRectMake(10, 36, 98, 24);
    win.windowLevel = 100000.0;
    win.backgroundColor = [UIColor clearColor];
    win.rootViewController = [[CUMiniBarVC alloc] init];
    win.hidden = NO;
    gBarWin = win;
}

__attribute__((constructor))
static void cu_init(void) {
    installWindowGuard();
    installCloudHooks();

    double delays[] = { 1.0, 4.0, 8.0, 12.0 };
    for (int i = 0; i < 4; i++) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delays[i] * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (i == 1) cu_setupMiniBar();
            if (i >= 2) {
                cu_spawnMenuDirectlyIfNeeded();
            } else {
                installCloudHooks();
            }
        });
    }
}
