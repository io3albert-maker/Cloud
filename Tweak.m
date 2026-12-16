#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#include <stdlib.h>
#include <string.h>

static UIViewController *findTopViewController(void) {
    UIWindow *targetWindow = nil;
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            UIWindowScene *ws = (UIWindowScene *)scene;
            for (UIWindow *w in ws.windows) {
                if (!w.hidden && w.rootViewController) {
                    if (w.isKeyWindow) {
                        targetWindow = w;
                        break;
                    }
                    if (!targetWindow) {
                        targetWindow = w;
                    }
                }
            }
        }
        if (targetWindow && targetWindow.isKeyWindow) break;
    }
    UIViewController *vc = targetWindow.rootViewController;
    while (vc.presentedViewController) {
        vc = vc.presentedViewController;
    }
    return vc;
}

static BOOL isSystemPath(const char *path) {
    if (!path) return YES;
    return (strncmp(path, "/System/", 8) == 0 ||
            strncmp(path, "/usr/lib/", 9) == 0 ||
            strncmp(path, "/Developer/", 11) == 0);
}

static BOOL isCloudImage(const char *img) {
    if (isSystemPath(img)) return NO;
    if (strstr(img, "Cloud.framework") != NULL) return YES;
    const char *slash = strrchr(img, '/');
    const char *leaf = slash ? (slash + 1) : img;
    return (strcmp(leaf, "Cloud") == 0);
}

static void dumpMethods(Class cls, BOOL isClassMethod, NSMutableString *outStr) {
    unsigned int count = 0;
    Class target = isClassMethod ? object_getClass(cls) : cls;
    Method *methods = class_copyMethodList(target, &count);
    if (!methods) return;
    for (unsigned int i = 0; i < count; i++) {
        const char *name = sel_getName(method_getName(methods[i]));
        const char *enc = method_getTypeEncoding(methods[i]);
        [outStr appendFormat:@"  %s %s  [%s]\n",
            isClassMethod ? "+" : "-",
            name ? name : "?",
            enc ? enc : "?"];
    }
    free(methods);
}

static NSString *collectCloudDump(void) {
    NSMutableString *report = [NSMutableString string];
    SEL targetSel = NSSelectorFromString(@"jUgpZcHZQuo06F:nonce:oiEDAMK8YqjOD9:wgabdW2IlT5Tci:bundle:version:gOA8R5rkPSBRSu:dyOk3SPSTM2CQ0:");

    [report appendString:@"=== LOADED NON-SYSTEM IMAGES ===\n"];
    uint32_t imgCount = _dyld_image_count();
    for (uint32_t i = 0; i < imgCount; i++) {
        const char *imgName = _dyld_get_image_name(i);
        if (!isSystemPath(imgName)) {
            const char *slash = strrchr(imgName, '/');
            const char *leaf = slash ? (slash + 1) : imgName;
            [report appendFormat:@"- %s\n", leaf];
        }
    }

    int numClasses = objc_getClassList(NULL, 0);
    if (numClasses <= 0) {
        [report appendString:@"\nNo Objective-C classes found.\n"];
        return report;
    }

    __unsafe_unretained Class *classes = (__unsafe_unretained Class *)malloc(sizeof(Class) * (size_t)numClasses);
    if (!classes) return @"Memory allocation error";
    numClasses = objc_getClassList(classes, numClasses);

    BOOL foundTarget = NO;
    [report appendString:@"\n=== CLOUD.FRAMEWORK CLASSES ===\n"];
    for (int i = 0; i < numClasses; i++) {
        Class cls = classes[i];
        const char *img = class_getImageName(cls);
        if (isCloudImage(img)) {
            [report appendFormat:@"\n@class %s\n", class_getName(cls)];
            dumpMethods(cls, YES, report);
            dumpMethods(cls, NO, report);
            if (class_getInstanceMethod(cls, targetSel) || class_getClassMethod(cls, targetSel)) {
                foundTarget = YES;
            }
            if (report.length > 24000) {
                [report appendString:@"\n...[truncated]...\n"];
                break;
            }
        }
    }

    if (!foundTarget) {
        [report appendString:@"\n=== FALLBACK TARGET SEARCH ===\n"];
        for (int i = 0; i < numClasses; i++) {
            Class cls = classes[i];
            const char *img = class_getImageName(cls);
            if (isSystemPath(img)) continue;
            if (class_getInstanceMethod(cls, targetSel) || class_getClassMethod(cls, targetSel)) {
                [report appendFormat:@"\n@class %s (%s)\n", class_getName(cls), img ? img : "?"];
                dumpMethods(cls, YES, report);
                dumpMethods(cls, NO, report);
                break;
            }
        }
    }

    free(classes);
    return report;
}

static void showDumpPopup(int attempt) {
    UIViewController *topVC = findTopViewController();
    if (!topVC) {
        if (attempt < 10) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                showDumpPopup(attempt + 1);
            });
        }
        return;
    }

    NSString *dump = collectCloudDump();
    [UIPasteboard generalPasteboard].string = dump;

    NSString *preview = dump.length > 250 ? [dump substringToIndex:250] : dump;
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Cloud Dump Ready"
                                                                   message:preview
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Copy" style:UIAlertActionStyleDefault handler:^(UIAlertAction * _Nonnull action) {
        [UIPasteboard generalPasteboard].string = dump;
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Close" style:UIAlertActionStyleCancel handler:nil]];
    [topVC presentViewController:alert animated:YES completion:nil];
}

__attribute__((constructor))
static void init_inspector(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        showDumpPopup(0);
    });
}
