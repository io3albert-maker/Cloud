#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#include <stdint.h>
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
static BOOL gHooksInstalled = NO;
static UIWindow *gFloatWin = nil;
static UIButton *gCopyBtn = nil;

static void cu_updateButtonCount(void);
static void cu_scheduleAutoCopy(double delaySec);

static void cu_log(NSString *msg) {
    if (!msg) return;
    @synchronized([NSObject class]) {
        if (!gLogs) gLogs = [NSMutableArray array];
        if (gLogs.count < 160) {
            [gLogs addObject:msg];
        }
    }
    NSLog(@"[CloudUnlocker] %@", msg);
    cu_updateButtonCount();
}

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

static void cu_invokeMenuSafely(id menuBlock, const char *fromMethod) {
    cu_log([NSString stringWithFormat:@"Intercepted %s (menu=%@)", fromMethod, menuBlock ? @"YES" : @"NO"]);
    if (!menuBlock) return;
    @synchronized([NSObject class]) {
        if (gMenuLaunched) return;
        gMenuLaunched = YES;
    }

    id menuCopy = [menuBlock copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        @try {
            const char *sig = cu_getBlockSignature(menuCopy);
            cu_log([NSString stringWithFormat:@"Menu block sig: %s", sig ? sig : "(null)"]);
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
            } else {
                ((void (^)(void))menuCopy)();
            }
            cu_log(@"Menu block invoked successfully");
        } @catch (NSException *e) {
            cu_log([NSString stringWithFormat:@"Menu exception: %@", e]);
        }
    });
}

// --- هوک‌های QEWAL56fyQbar2 ---

static void hook_entry4(id self, SEL _cmd, id a1, id a2, id a3, id menu) {
    cu_invokeMenuSafely(menu, sel_getName(_cmd));
}

static void hook_ui6(id self, SEL _cmd, id a1, id a2, id a3, id a4, id menu, id msg) {
    cu_invokeMenuSafely(menu, sel_getName(_cmd));
}

static void hook_flow6(id self, SEL _cmd, id a1, id a2, id a3, id a4, id a5, id menu) {
    cu_invokeMenuSafely(menu, sel_getName(_cmd));
}

static void hook_retry7(id self, SEL _cmd, id a1, unsigned long long attempt, unsigned long long gen, id ver, id name, id scheme, id menu) {
    cu_invokeMenuSafely(menu, sel_getName(_cmd));
}

static void hook_heartbeat(id self, SEL _cmd, id a1, unsigned long long c, unsigned long long q, unsigned long long g, id name, id ver, double delay) {
    cu_log(@"Blocked heartbeat");
}

static void hook_noop4(id self, SEL _cmd, id a1, id a2, id a3, unsigned long long a4) {
    cu_log(@"Blocked qtVPjuVWv4PgYk");
}

// --- هوک تایمر انقضا در sub_107F ---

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

// --- ردیابی دقیق خطا و تماس‌های شبکه در Od81ypTY3etrUW ---

typedef id (*ErrorDescIMP)(id, SEL, NSInteger, id);
static ErrorDescIMP gOrigErrorDesc = NULL;

static id hook_errorDesc(id self, SEL _cmd, NSInteger code, id desc) {
    cu_log([NSString stringWithFormat:@"Od81 error:%ld desc:%@", (long)code, desc]);
    NSArray<NSString *> *syms = [NSThread callStackSymbols];
    NSUInteger limit = syms.count < 8 ? syms.count : 8;
    for (NSUInteger i = 0; i < limit; i++) {
        cu_log([NSString stringWithFormat:@"  #%lu %@", (unsigned long)i, syms[i]]);
    }
    cu_scheduleAutoCopy(1.0);
    return gOrigErrorDesc ? gOrigErrorDesc(self, _cmd, code, desc) : nil;
}

typedef void (*Net3IMP)(id, SEL, id, id, id);
static Net3IMP gOrigNet3 = NULL;
static void hook_net3(id self, SEL _cmd, id a1, id a2, id comp) {
    cu_log([NSString stringWithFormat:@"Od81 pN8(3): %@", a1]);
    if (gOrigNet3) gOrigNet3(self, _cmd, a1, a2, comp);
}

typedef void (*Net4IMP)(id, SEL, id, id, id, id);
static Net4IMP gOrigNet4 = NULL;
static void hook_net4(id self, SEL _cmd, id a1, id a2, id a3, id comp) {
    cu_log([NSString stringWithFormat:@"Od81 pN8(4): %@", a1]);
    if (gOrigNet4) gOrigNet4(self, _cmd, a1, a2, a3, comp);
}

typedef BOOL (*VerifyKeyIMP)(id, SEL, void *);
static VerifyKeyIMP gOrigVerifyKey = NULL;
static BOOL hook_verifyKey(id self, SEL _cmd, void *keyRef) {
    BOOL res = gOrigVerifyKey ? gOrigVerifyKey(self, _cmd, keyRef) : NO;
    cu_log([NSString stringWithFormat:@"Od81 oJ6cCZwodKt82J -> %d", res]);
    return res;
}

typedef void (*VDAIMP)(id, SEL, BOOL);
static VDAIMP gOrigNoticeVDA = NULL;
static void hook_noticeVDA(id self, SEL _cmd, BOOL animated) {
    if (gOrigNoticeVDA) gOrigNoticeVDA(self, _cmd, animated);
    id t = [self respondsToSelector:NSSelectorFromString(@"noticeTitle")] ? ((id (*)(id, SEL))objc_msgSend)(self, NSSelectorFromString(@"noticeTitle")) : nil;
    id m = [self respondsToSelector:NSSelectorFromString(@"noticeMessage")] ? ((id (*)(id, SEL))objc_msgSend)(self, NSSelectorFromString(@"noticeMessage")) : nil;
    id b = [self respondsToSelector:NSSelectorFromString(@"en1LxLVyFHOQnt")] ? ((id (*)(id, SEL))objc_msgSend)(self, NSSelectorFromString(@"en1LxLVyFHOQnt")) : nil;
    cu_log([NSString stringWithFormat:@"BJ1Ny4XGqnjOvE appeared! title=%@ msg=%@ btn=%@", t, m, b]);
    cu_scheduleAutoCopy(0.8);
}

static VDAIMP gOrigKeyVDA = NULL;
static void hook_keyVDA(id self, SEL _cmd, BOOL animated) {
    if (gOrigKeyVDA) gOrigKeyVDA(self, _cmd, animated);
    cu_log(@"QPkmv641myhc73 (KeyVC) appeared!");
    cu_scheduleAutoCopy(0.8);
}

static VDAIMP gOrigInstallVDA = NULL;
static void hook_installVDA(id self, SEL _cmd, BOOL animated) {
    if (gOrigInstallVDA) gOrigInstallVDA(self, _cmd, animated);
    cu_log(@"Y6BQEYanjh6C3I (InstallVC) appeared!");
    cu_scheduleAutoCopy(0.8);
}

// --- نصب هوک‌ها ---

static void replaceClassMethod(Class cls, NSString *selName, IMP newImp) {
    Method m = class_getClassMethod(cls, NSSelectorFromString(selName));
    if (m) method_setImplementation(m, newImp);
}

static void replaceInstanceMethod(Class cls, NSString *selName, IMP newImp) {
    Method m = class_getInstanceMethod(cls, NSSelectorFromString(selName));
    if (m) method_setImplementation(m, newImp);
}

static void installCloudHooks(const char *stage) {
    @synchronized([NSObject class]) {
        if (gHooksInstalled) return;

        Class authCls = NSClassFromString(@"QEWAL56fyQbar2");
        if (!authCls) {
            cu_log([NSString stringWithFormat:@"Stage %s: QEWAL56fyQbar2 not loaded yet", stage]);
            return;
        }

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
        }

        Class netCls = NSClassFromString(@"Od81ypTY3etrUW");
        if (netCls) {
            Method em = class_getInstanceMethod(netCls, NSSelectorFromString(@"error:description:"));
            if (em) { gOrigErrorDesc = (ErrorDescIMP)method_getImplementation(em); method_setImplementation(em, (IMP)hook_errorDesc); }

            Method m3 = class_getInstanceMethod(netCls, NSSelectorFromString(@"pN8MxpmxepnAEh:body:completion:"));
            if (m3) { gOrigNet3 = (Net3IMP)method_getImplementation(m3); method_setImplementation(m3, (IMP)hook_net3); }

            Method m4 = class_getInstanceMethod(netCls, NSSelectorFromString(@"pN8MxpmxepnAEh:body:sTV8yr99C4UDyd:completion:"));
            if (m4) { gOrigNet4 = (Net4IMP)method_getImplementation(m4); method_setImplementation(m4, (IMP)hook_net4); }

            Method mk = class_getInstanceMethod(netCls, NSSelectorFromString(@"oJ6cCZwodKt82J:"));
            if (mk) { gOrigVerifyKey = (VerifyKeyIMP)method_getImplementation(mk); method_setImplementation(mk, (IMP)hook_verifyKey); }
        }

        Class noticeCls = NSClassFromString(@"BJ1Ny4XGqnjOvE");
        if (noticeCls) {
            Method nv = class_getInstanceMethod(noticeCls, @selector(viewDidAppear:));
            if (nv) { gOrigNoticeVDA = (VDAIMP)method_getImplementation(nv); method_setImplementation(nv, (IMP)hook_noticeVDA); }
        }

        Class keyCls = NSClassFromString(@"QPkmv641myhc73");
        if (keyCls) {
            Method kv = class_getInstanceMethod(keyCls, @selector(viewDidAppear:));
            if (kv) { gOrigKeyVDA = (VDAIMP)method_getImplementation(kv); method_setImplementation(kv, (IMP)hook_keyVDA); }
        }

        Class instCls = NSClassFromString(@"Y6BQEYanjh6C3I");
        if (instCls) {
            Method iv = class_getInstanceMethod(instCls, @selector(viewDidAppear:));
            if (iv) { gOrigInstallVDA = (VDAIMP)method_getImplementation(iv); method_setImplementation(iv, (IMP)hook_installVDA); }
        }

        gHooksInstalled = YES;
        cu_log([NSString stringWithFormat:@"Hooks installed at stage: %s", stage]);
    }
}

static void onImageAdded(const struct mach_header *mh, intptr_t vmaddr_slide) {
    if (gHooksInstalled) return;
    Dl_info info;
    if (dladdr(mh, &info) && info.dli_fname && strstr(info.dli_fname, "/Cloud.framework/") != NULL) {
        installCloudHooks("dyld_add_image");
    }
}

// --- گزارش‌گیری و پنجره شناور روی بالاترین لایه ---

static void cu_collectViewText(UIView *v, int depth, NSMutableString *outStr) {
    if (!v || depth > 10) return;
    if ([v isKindOfClass:[UILabel class]]) {
        NSString *t = ((UILabel *)v).text;
        if (t.length > 0) [outStr appendFormat:@"  Label(%s): %@\n", object_getClassName(v), t];
    } else if ([v isKindOfClass:[UIButton class]]) {
        NSString *t = [(UIButton *)v currentTitle];
        if (t.length > 0) [outStr appendFormat:@"  Button(%s): %@\n", object_getClassName(v), t];
    }
    for (UIView *sub in v.subviews) {
        cu_collectViewText(sub, depth + 1, outStr);
    }
}

static NSString *cu_buildTraceReport(void) {
    NSMutableString *rep = [NSMutableString stringWithString:@"=== CU TRACE V2 ===\n"];
    @synchronized([NSObject class]) {
        [rep appendFormat:@"hooks=%d menuLaunched=%d logs=%lu\n", gHooksInstalled, gMenuLaunched, (unsigned long)gLogs.count];
        for (NSString *line in gLogs) {
            [rep appendFormat:@"%@\n", line];
        }
    }
    [rep appendString:@"=== WINDOWS ===\n"];
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                if (w == gFloatWin || w.hidden) continue;
                UIViewController *vc = w.rootViewController;
                while (vc.presentedViewController) vc = vc.presentedViewController;
                [rep appendFormat:@"Window(%s) lvl=%.0f topVC=%s\n",
                    object_getClassName(w), w.windowLevel, vc ? object_getClassName(vc) : "nil"];
                cu_collectViewText(w, 0, rep);
            }
        }
    }
    return rep;
}

static void cu_updateButtonCount(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gCopyBtn) return;
        NSUInteger c = 0;
        @synchronized([NSObject class]) { c = gLogs.count; }
        [gCopyBtn setTitle:[NSString stringWithFormat:@"Copy (%lu)", (unsigned long)c] forState:UIControlStateNormal];
    });
}

static void cu_scheduleAutoCopy(double delaySec) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delaySec * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [UIPasteboard generalPasteboard].string = cu_buildTraceReport();
        if (gFloatWin) {
            gFloatWin.windowLevel = 100000.0;
            gFloatWin.hidden = NO;
        }
    });
}

@interface CUFloatVC : UIViewController
@end

@implementation CUFloatVC
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor clearColor];
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
    btn.frame = self.view.bounds;
    btn.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    btn.backgroundColor = [UIColor colorWithRed:0.1 green:0.5 blue:0.95 alpha:0.92];
    btn.layer.cornerRadius = 8;
    [btn setTitle:@"Copy Log" forState:UIControlStateNormal];
    [btn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    btn.titleLabel.font = [UIFont boldSystemFontOfSize:13];
    [btn addTarget:self action:@selector(copyTapped:) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:btn];
    gCopyBtn = btn;
    cu_updateButtonCount();
}

- (void)copyTapped:(UIButton *)sender {
    [UIPasteboard generalPasteboard].string = cu_buildTraceReport();
    [sender setTitle:@"Copied!" forState:UIControlStateNormal];
}
@end

static void cu_createTopOverlay(int attempt) {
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
                cu_createTopOverlay(attempt + 1);
            });
        }
        return;
    }

    UIWindow *win = [[UIWindow alloc] initWithWindowScene:targetScene];
    win.frame = CGRectMake(16, 44, 118, 34);
    win.windowLevel = 100000.0;
    win.backgroundColor = [UIColor clearColor];
    win.rootViewController = [[CUFloatVC alloc] init];
    win.hidden = NO;
    gFloatWin = win;
}

@interface CUEarlyLoader : NSObject
@end

@implementation CUEarlyLoader
+ (void)load {
    @autoreleasepool {
        _dyld_register_func_for_add_image(onImageAdded);
        installCloudHooks("+load");
    }
}
@end

__attribute__((constructor))
static void cu_init(void) {
    installCloudHooks("constructor");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        cu_createTopOverlay(0);
    });
    cu_scheduleAutoCopy(10.0);
    cu_scheduleAutoCopy(16.0);
}
