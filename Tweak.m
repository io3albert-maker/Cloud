#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>

typedef void (*SetLevelIMP)(id, SEL, UIWindowLevel);
typedef void (*SetHiddenIMP)(id, SEL, BOOL);
typedef void (*MakeKeyIMP)(id, SEL);

static SetLevelIMP gOrigSetLevel = NULL;
static SetHiddenIMP gOrigSetHidden = NULL;
static MakeKeyIMP gOrigMakeKeyAndVisible = NULL;
static MakeKeyIMP gOrigMakeKey = NULL;
static BOOL gInstalled = NO;

static BOOL isVerifyErrorLevel(UIWindowLevel level) {
    // فقط پنجره ارور وریفای (لول 4000)؛ آلرت‌های سیستم (2000) و کیبورد دست‌نخورده می‌مانند
    return (level >= 3500.0 && level <= 4500.0);
}

static void hideVerifyWindow(UIWindow *w) {
    if (!w) return;
    w.userInteractionEnabled = NO;
    w.alpha = 0.0;
    if (gOrigSetHidden) {
        gOrigSetHidden(w, @selector(setHidden:), YES);
    }
}

static void hk_setLevel(id self, SEL _cmd, UIWindowLevel level) {
    if (gOrigSetLevel) {
        gOrigSetLevel(self, _cmd, level);
    }
    if (isVerifyErrorLevel(level)) {
        hideVerifyWindow((UIWindow *)self);
    }
}

static void hk_setHidden(id self, SEL _cmd, BOOL hidden) {
    UIWindow *w = (UIWindow *)self;
    if (!hidden && isVerifyErrorLevel(w.windowLevel)) {
        hideVerifyWindow(w);
        return;
    }
    if (gOrigSetHidden) {
        gOrigSetHidden(self, _cmd, hidden);
    }
}

static void hk_makeKeyAndVisible(id self, SEL _cmd) {
    UIWindow *w = (UIWindow *)self;
    if (isVerifyErrorLevel(w.windowLevel)) {
        hideVerifyWindow(w);
        return;
    }
    if (gOrigMakeKeyAndVisible) {
        gOrigMakeKeyAndVisible(self, _cmd);
    }
}

static void hk_makeKeyWindow(id self, SEL _cmd) {
    UIWindow *w = (UIWindow *)self;
    if (isVerifyErrorLevel(w.windowLevel)) {
        hideVerifyWindow(w);
        return;
    }
    if (gOrigMakeKey) {
        gOrigMakeKey(self, _cmd);
    }
}

static void sweepVerifyWindows(void) {
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                if (isVerifyErrorLevel(w.windowLevel)) {
                    hideVerifyWindow(w);
                }
            }
        }
    }
}

static void installVerifyGuard(void) {
    @synchronized([UIWindow class]) {
        if (gInstalled) return;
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
            gOrigMakeKey = (MakeKeyIMP)method_getImplementation(mKey);
            method_setImplementation(mKey, (IMP)hk_makeKeyWindow);
        }

        gInstalled = YES;
    }
}

__attribute__((constructor))
static void cu_verify_bypass_init(void) {
    installVerifyGuard();

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        sweepVerifyWindows();
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        sweepVerifyWindows();
    });
}
