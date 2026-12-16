#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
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

static BOOL isRealCloudImage(const char *img) {
    if (!img) return NO;
    return (strstr(img, "/Cloud.framework/") != NULL);
}

static void dumpIvars(Class cls, NSMutableString *outStr) {
    unsigned int count = 0;
    Ivar *ivars = class_copyIvarList(cls, &count);
    if (!ivars) return;
    for (unsigned int i = 0; i < count; i++) {
        const char *name = ivar_getName(ivars[i]);
        const char *type = ivar_getTypeEncoding(ivars[i]);
        [outStr appendFormat:@"  ivar %s : %s\n", name ? name : "?", type ? type : "?"];
    }
    free(ivars);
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

static NSString *collectRealCloudDump(void) {
    NSMutableString *report = [NSMutableString string];
    int numClasses = objc_getClassList(NULL, 0);
    if (numClasses <= 0) return @"No classes found";

    __unsafe_unretained Class *classes = (__unsafe_unretained Class *)malloc(sizeof(Class) * (size_t)numClasses);
    if (!classes) return @"Memory error";
    numClasses = objc_getClassList(classes, numClasses);

    int foundCount = 0;
    [report appendString:@"=== REAL /Cloud.framework/ CLASSES ===\n"];
    for (int i = 0; i < numClasses; i++) {
        Class cls = classes[i];
        const char *img = class_getImageName(cls);
        if (!isRealCloudImage(img)) continue;

        const char *name = class_getName(cls);
        if (name && (strncmp(name, "CSToast", 7) == 0 ||
                     strcmp(name, "MetalContext") == 0 ||
                     strcmp(name, "MetalBuffer") == 0 ||
                     strcmp(name, "FramebufferDescriptor") == 0)) {
            [report appendFormat:@"\n@class %s (skipped)\n", name];
            foundCount++;
            continue;
        }

        foundCount++;
        Class superCls = class_getSuperclass(cls);
        [report appendFormat:@"\n@class %s : %s\n",
            name ? name : "?",
            superCls ? class_getName(superCls) : "nil"];
        dumpIvars(cls, report);
        dumpMethods(cls, YES, report);
        dumpMethods(cls, NO, report);

        if (report.length > 80000) {
            [report appendString:@"\n...[truncated at 80KB]...\n"];
            break;
        }
    }

    [report appendFormat:@"\n=== TOTAL REAL CLOUD CLASSES: %d ===\n", foundCount];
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

    NSString *dump = collectRealCloudDump();
    [UIPasteboard generalPasteboard].string = dump;

    NSString *preview = dump.length > 250 ? [dump substringToIndex:250] : dump;
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Real Cloud Dump Ready"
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
