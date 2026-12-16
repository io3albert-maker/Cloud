#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <dlfcn.h>
#include <execinfo.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

static NSMutableArray<NSString *> *gLogs = nil;
static BOOL gGlobalHooksInstalled = NO;
static BOOL gCloudAnalyzed = NO;
static UIWindow *gFloatWin = nil;
static UIButton *gCopyBtn = nil;
static __thread int gInHook = 0;

static void cu_updateButtonCount(void);

static void cu_log(NSString *msg) {
    if (!msg) return;
    @synchronized([NSObject class]) {
        if (!gLogs) gLogs = [NSMutableArray array];
        if (gLogs.count < 300) {
            [gLogs addObject:msg];
        }
    }
    NSLog(@"[CloudUnlocker] %@", msg);
    cu_updateButtonCount();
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

// --- ردیابی NSURLConnection و CFNetwork ---

typedef void (*ConnAsyncIMP)(id, SEL, NSURLRequest *, NSOperationQueue *, id);
static ConnAsyncIMP gOrigConnAsync = NULL;
static void hk_connAsync(id self, SEL _cmd, NSURLRequest *req, NSOperationQueue *q, id handler) {
    if (!gInHook && req.URL) {
        gInHook = 1;
        cu_log([NSString stringWithFormat:@"NSURLConnAsync [%@] %@", cu_callerTag(), req.URL.absoluteString]);
        gInHook = 0;
    }
    if (gOrigConnAsync) gOrigConnAsync(self, _cmd, req, q, handler);
}

typedef id (*ConnInitDelIMP)(id, SEL, NSURLRequest *, id);
static ConnInitDelIMP gOrigConnInitDel = NULL;
static id hk_connInitDel(id self, SEL _cmd, NSURLRequest *req, id del) {
    if (!gInHook && req.URL) {
        gInHook = 1;
        cu_log([NSString stringWithFormat:@"NSURLConnDel [%@] %@", cu_callerTag(), req.URL.absoluteString]);
        gInHook = 0;
    }
    return gOrigConnInitDel ? gOrigConnInitDel(self, _cmd, req, del) : nil;
}

typedef id (*ConnInitDelImmIMP)(id, SEL, NSURLRequest *, id, BOOL);
static ConnInitDelImmIMP gOrigConnInitDelImm = NULL;
static id hk_connInitDelImm(id self, SEL _cmd, NSURLRequest *req, id del, BOOL imm) {
    if (!gInHook && req.URL) {
        gInHook = 1;
        cu_log([NSString stringWithFormat:@"NSURLConnDelImm [%@] %@", cu_callerTag(), req.URL.absoluteString]);
        gInHook = 0;
    }
    return gOrigConnInitDelImm ? gOrigConnInitDelImm(self, _cmd, req, del, imm) : nil;
}

// --- مخفی‌سازی خودکار پنجره قفل SpooLib ---

typedef void (*SetLevelIMP)(id, SEL, UIWindowLevel);
static SetLevelIMP gOrigSetLevel = NULL;

static void hk_setLevel(id self, SEL _cmd, UIWindowLevel level) {
    if (gOrigSetLevel) gOrigSetLevel(self, _cmd, level);
    if (gInHook || self == gFloatWin) return;
    if (level >= 2000.0 && level < 99999.0) {
        gInHook = 1;
        UIWindow *w = (UIWindow *)self;
        w.hidden = YES;
        w.userInteractionEnabled = NO;
        cu_log([NSString stringWithFormat:@"Auto-hid Blocker lvl=%.0f [%@]", level, cu_callerTag()]);
        gInHook = 0;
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

        Class connCls = NSClassFromString(@"NSURLConnection");
        if (connCls) {
            Method ma = class_getClassMethod(connCls, @selector(sendAsynchronousRequest:queue:completionHandler:));
            if (ma) { gOrigConnAsync = (ConnAsyncIMP)method_getImplementation(ma); method_setImplementation(ma, (IMP)hk_connAsync); }

            Method md = class_getInstanceMethod(connCls, @selector(initWithRequest:delegate:));
            if (md) { gOrigConnInitDel = (ConnInitDelIMP)method_getImplementation(md); method_setImplementation(md, (IMP)hk_connInitDel); }

            Method mdi = class_getInstanceMethod(connCls, @selector(initWithRequest:delegate:startImmediately:));
            if (mdi) { gOrigConnInitDelImm = (ConnInitDelImmIMP)method_getImplementation(mdi); method_setImplementation(mdi, (IMP)hk_connInitDelImm); }
        }

        gGlobalHooksInstalled = YES;
    }
}

// --- تحلیل عمیق باینری Cloud.framework در حافظه ---

static void analyzeCloudBinary(void) {
    @synchronized([NSObject class]) {
        if (gCloudAnalyzed) return;

        uint32_t count = _dyld_image_count();
        for (uint32_t i = 0; i < count; i++) {
            const char *name = _dyld_get_image_name(i);
            if (!name || strstr(name, "/Cloud.framework/") == NULL) continue;

            const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(i);
            intptr_t slide = _dyld_get_image_vmaddr_slide(i);
            if (!hdr || hdr->magic != MH_MAGIC_64) break;

            uintptr_t base = (uintptr_t)hdr;
            uintptr_t text_addr = 0, text_size = 0;
            uintptr_t classrefs_addr = 0, classrefs_size = 0;
            const struct symtab_command *symtab_cmd = NULL;
            uintptr_t linkedit_base = 0;

            const uint8_t *cmd_ptr = (const uint8_t *)(hdr + 1);
            for (uint32_t c = 0; c < hdr->ncmds; c++) {
                const struct load_command *lc = (const struct load_command *)cmd_ptr;
                if (lc->cmd == LC_SYMTAB) {
                    symtab_cmd = (const struct symtab_command *)lc;
                } else if (lc->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                    if (strcmp(seg->segname, "__LINKEDIT") == 0) {
                        linkedit_base = (uintptr_t)slide + seg->vmaddr - seg->fileoff;
                    }
                    const struct section_64 *sects = (const struct section_64 *)(seg + 1);
                    for (uint32_t s = 0; s < seg->nsects; s++) {
                        uint32_t stype = sects[s].flags & SECTION_TYPE;
                        if (strcmp(sects[s].sectname, "__text") == 0) {
                            text_addr = (uintptr_t)slide + sects[s].addr;
                            text_size = (uintptr_t)sects[s].size;
                        } else if (strcmp(sects[s].sectname, "__objc_classrefs") == 0) {
                            classrefs_addr = (uintptr_t)slide + sects[s].addr;
                            classrefs_size = (uintptr_t)sects[s].size;
                        } else if (stype == S_MOD_INIT_FUNC_POINTERS) {
                            uintptr_t *inits = (uintptr_t *)((uintptr_t)slide + sects[s].addr);
                            size_t n = sects[s].size / sizeof(uintptr_t);
                            for (size_t k = 0; k < n; k++) {
                                cu_log([NSString stringWithFormat:@"MOD_INIT[%zu]: Cloud+0x%lx", k, (unsigned long)(inits[k] - base)]);
                            }
                        }
                    }
                }
                cmd_ptr += lc->cmdsize;
            }

            // ۱. پیدا کردن توابع ارجاع‌دهنده به QEWAL56fyQbar2 و OverlayView و FloatView
            Class targetClasses[3] = {
                NSClassFromString(@"QEWAL56fyQbar2"),
                NSClassFromString(@"OverlayView"),
                NSClassFromString(@"FloatView")
            };
            const char *targetNames[3] = { "QEWAL56fyQbar2", "OverlayView", "FloatView" };
            uintptr_t refSlots[3] = { 0, 0, 0 };

            if (classrefs_addr && classrefs_size) {
                void **slots = (void **)classrefs_addr;
                size_t nslots = classrefs_size / sizeof(void *);
                for (size_t s = 0; s < nslots; s++) {
                    for (int t = 0; t < 3; t++) {
                        if (targetClasses[t] && slots[s] == (__bridge void *)targetClasses[t]) {
                            refSlots[t] = (uintptr_t)&slots[s];
                            cu_log([NSString stringWithFormat:@"ClassRef %s @ Cloud+0x%lx", targetNames[t], (unsigned long)(refSlots[t] - base)]);
                        }
                    }
                }
            }

            if (text_addr && text_size >= 8) {
                const uint32_t *insns = (const uint32_t *)text_addr;
                size_t ninsns = text_size / 4;
                for (size_t idx = 0; idx + 1 < ninsns; idx++) {
                    uint32_t insn = insns[idx];
                    if ((insn & 0x9F000000) == 0x90000000) { // ADRP
                        uint32_t rd = insn & 0x1F;
                        uint64_t immlo = (insn >> 29) & 0x3;
                        uint64_t immhi = (insn >> 5) & 0x7FFFF;
                        int64_t imm = ((int64_t)(((immhi << 2) | immlo) << 43)) >> 31;
                        uintptr_t pc = (uintptr_t)&insns[idx];
                        uintptr_t page = (pc & ~(uintptr_t)0xFFF) + (uintptr_t)imm;

                        for (size_t ahead = 1; ahead <= 4 && idx + ahead < ninsns; ahead++) {
                            uint32_t insn2 = insns[idx + ahead];
                            if ((insn2 & 0xFFC00000) == 0xF9400000) { // LDR Xt, [Xn, #imm]
                                uint32_t rn = (insn2 >> 5) & 0x1F;
                                if (rn == rd) {
                                    uintptr_t off = ((insn2 >> 10) & 0xFFF) * 8;
                                    uintptr_t target = page + off;
                                    for (int t = 0; t < 3; t++) {
                                        if (refSlots[t] && target == refSlots[t]) {
                                            cu_log([NSString stringWithFormat:@"XREF %s @ Cloud+0x%lx", targetNames[t], (unsigned long)(pc - base)]);
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }

                // ۲. استخراج تماس‌های BL داخل بازه SpooLib (0x16F800 .. 0x171A00)
                uintptr_t scanStart = base + 0x16F800;
                uintptr_t scanEnd   = base + 0x171A00;
                if (scanStart < text_addr) scanStart = text_addr;
                if (scanEnd > text_addr + text_size) scanEnd = text_addr + text_size;

                cu_log(@"--- SpooLib BL Calls (0x16F800..0x171A00) ---");
                for (uintptr_t p = scanStart; p + 4 <= scanEnd; p += 4) {
                    uint32_t insn = *(const uint32_t *)p;
                    if ((insn & 0xFC000000) == 0x94000000) { // BL
                        int32_t simm = ((int32_t)(insn << 6)) >> 4;
                        uintptr_t dst = p + (intptr_t)simm;
                        Dl_info dinfo;
                        if (dladdr((void *)dst, &dinfo) && dinfo.dli_sname) {
                            cu_log([NSString stringWithFormat:@"  +0x%lx -> %s", (unsigned long)(p - base), dinfo.dli_sname]);
                        } else if (dst >= base && dst < text_addr + text_size) {
                            cu_log([NSString stringWithFormat:@"  +0x%lx -> Cloud+0x%lx", (unsigned long)(p - base), (unsigned long)(dst - base)]);
                        }
                    }
                }
            }

            // ۳. لیست نمادهای خارجی مهم در Cloud
            if (symtab_cmd && linkedit_base) {
                const struct nlist_64 *symtab = (const struct nlist_64 *)(linkedit_base + symtab_cmd->symoff);
                const char *strtab = (const char *)(linkedit_base + symtab_cmd->stroff);
                NSMutableArray<NSString *> *imports = [NSMutableArray array];
                for (uint32_t s = 0; s < symtab_cmd->nsyms; s++) {
                    if ((symtab[s].n_type & N_TYPE) != N_UNDF) continue;
                    uint32_t strx = symtab[s].n_un.n_strx;
                    if (strx == 0 || strx >= symtab_cmd->strsize) continue;
                    const char *sn = strtab + strx;
                    if (strncmp(sn, "_objc_", 6) == 0 || strncmp(sn, "__Block_", 8) == 0 ||
                        strncmp(sn, "_NSLog", 6) == 0 || strncmp(sn, "_CFRelease", 10) == 0 ||
                        strncmp(sn, "_CFRetain", 9) == 0 || strncmp(sn, "_dispatch_", 10) == 0) continue;
                    if (strstr(sn, "Sec") || strstr(sn, "CF") || strstr(sn, "NS") ||
                        strstr(sn, "SSL") || strstr(sn, "TLS") || strstr(sn, "nw_") ||
                        strstr(sn, "sock") || strstr(sn, "http") || strstr(sn, "URL") ||
                        strstr(sn, "CC") || strstr(sn, "sysctl") || strstr(sn, "dyld") ||
                        strstr(sn, "dlopen") || strstr(sn, "dlsym") || strstr(sn, "ptrace")) {
                        [imports addObject:[NSString stringWithUTF8String:sn]];
                    }
                }
                cu_log([NSString stringWithFormat:@"Imports(%lu): %@", (unsigned long)imports.count, [imports componentsJoinedByString:@", "]]);
            }

            gCloudAnalyzed = YES;
            break;
        }
    }
}

static void onImageAdded(const struct mach_header *mh, intptr_t vmaddr_slide) {
    Dl_info info;
    if (dladdr(mh, &info) && info.dli_fname && strstr(info.dli_fname, "/Cloud.framework/") != NULL) {
        analyzeCloudBinary();
    }
}

// --- نوار کپی شناور ---

static NSString *cu_buildReport(void) {
    NSMutableString *rep = [NSMutableString stringWithString:@"=== CU BINARY TRACE ===\n"];
    @synchronized([NSObject class]) {
        for (NSString *line in gLogs) {
            [rep appendFormat:@"%@\n", line];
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

@interface CUBarVC : UIViewController
@end

@implementation CUBarVC
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor clearColor];

    UIButton *copyBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    copyBtn.frame = CGRectMake(0, 0, 108, 32);
    copyBtn.backgroundColor = [UIColor colorWithRed:0.10 green:0.48 blue:0.95 alpha:0.92];
    copyBtn.layer.cornerRadius = 8;
    [copyBtn setTitle:@"Copy Log" forState:UIControlStateNormal];
    [copyBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    copyBtn.titleLabel.font = [UIFont boldSystemFontOfSize:12];
    [copyBtn addTarget:self action:@selector(onCopy:) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:copyBtn];
    gCopyBtn = copyBtn;

    UIButton *hideBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    hideBtn.frame = CGRectMake(112, 0, 54, 32);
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
    [UIPasteboard generalPasteboard].string = cu_buildReport();
    [sender setTitle:@"Copied!" forState:UIControlStateNormal];
}

- (void)onHide:(UIButton *)sender {
    if (gFloatWin) gFloatWin.hidden = YES;
}
@end

static void cu_setupBar(int attempt) {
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
                cu_setupBar(attempt + 1);
            });
        }
        return;
    }

    UIWindow *win = [[UIWindow alloc] initWithWindowScene:targetScene];
    win.frame = CGRectMake(16, 44, 166, 32);
    win.windowLevel = 100000.0;
    win.backgroundColor = [UIColor clearColor];
    win.rootViewController = [[CUBarVC alloc] init];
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
        analyzeCloudBinary();
    }
}
@end

__attribute__((constructor))
static void cu_init(void) {
    installGlobalHooks();
    analyzeCloudBinary();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        cu_setupBar(0);
    });
}
