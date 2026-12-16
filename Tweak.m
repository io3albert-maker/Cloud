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

static BOOL gMenuLaunched = NO;
static BOOL gHooksInstalled = NO;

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
            } else {
                ((void (^)(void))menuCopy)();
            }
        } @catch (NSException *e) {
            NSLog(@"[CloudUnlocker] menu exception: %@", e);
        }
    });
}

// --- هوک‌های دقیق کلاس QEWAL56fyQbar2 ---

static void hook_entry4(id self, SEL _cmd, id a1, id a2, id a3, id menu) {
    cu_invokeMenuSafely(menu);
}

static void hook_ui6(id self, SEL _cmd, id a1, id a2, id a3, id a4, id menu, id msg) {
    cu_invokeMenuSafely(menu);
}

static void hook_flow6(id self, SEL _cmd, id a1, id a2, id a3, id a4, id a5, id menu) {
    cu_invokeMenuSafely(menu);
}

static void hook_retry7(id self, SEL _cmd, id a1, unsigned long long attempt, unsigned long long gen, id ver, id name, id scheme, id menu) {
    cu_invokeMenuSafely(menu);
}

static void hook_heartbeat(id self, SEL _cmd, id a1, unsigned long long c, unsigned long long q, unsigned long long g, id name, id ver, double delay) {
    // مسدود کردن چک دوره‌ای سرور در پس‌زمینه
}

static void hook_noop4(id self, SEL _cmd, id a1, id a2, id a3, unsigned long long a4) {
    // جلوگیری از اخطار یا بستن سشن
}

// --- هوک‌های تایمر انقضای منو در کلاس sub_107F ---

static void cu_setLifetimeText(id self) {
    SEL setSel = NSSelectorFromString(@"setFormattedTimeString:");
    if ([self respondsToSelector:setSel]) {
        ((void (*)(id, SEL, id))objc_msgSend)(self, setSel, @"Lifetime");
    }
}

static void hook_stc(id self, SEL _cmd) {
    cu_setLifetimeText(self);
}

static void hook_uc(id self, SEL _cmd) {
    cu_setLifetimeText(self);
}

static NSString *hook_ftfs(id self, SEL _cmd, long long sec) {
    return @"Lifetime";
}

static NSString *hook_formattedTime(id self, SEL _cmd) {
    return @"Lifetime";
}

// --- ابزار نصب هوک ---

static void replaceClassMethod(Class cls, NSString *selName, IMP newImp) {
    Method m = class_getClassMethod(cls, NSSelectorFromString(selName));
    if (m) {
        method_setImplementation(m, newImp);
    }
}

static void replaceInstanceMethod(Class cls, NSString *selName, IMP newImp) {
    Method m = class_getInstanceMethod(cls, NSSelectorFromString(selName));
    if (m) {
        method_setImplementation(m, newImp);
    }
}

static void installCloudHooks(void) {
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
        }

        gHooksInstalled = YES;
        NSLog(@"[CloudUnlocker] Hooks installed on QEWAL56fyQbar2 & sub_107F");
    }
}

static void onImageAdded(const struct mach_header *mh, intptr_t vmaddr_slide) {
    if (gHooksInstalled) return;
    Dl_info info;
    if (dladdr(mh, &info) && info.dli_fname && strstr(info.dli_fname, "/Cloud.framework/") != NULL) {
        installCloudHooks();
    }
}

__attribute__((constructor))
static void cu_init(void) {
    _dyld_register_func_for_add_image(onImageAdded);
    installCloudHooks();

    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidFinishLaunchingNotification
                                                      object:nil
                                                       queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification *note) {
        installCloudHooks();
    }];

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        installCloudHooks();
    });
}
