// Built with ARC (-fobjc-arc), like the app.
#import <Cocoa/Cocoa.h>
#import <Virtualization/Virtualization.h>
#import <objc/runtime.h>
#include "window_darwin.h"
#include "_cgo_export.h"

// One window per box; boxes are opened one at a time, but keep a map so a
// late close for an old handle cannot touch a new window.
static NSMutableDictionary<NSNumber *, NSWindow *> *boxWindows;

@interface CVBoxWindowDelegate : NSObject <NSWindowDelegate>
@property(nonatomic) uintptr_t handle;
@property(nonatomic) BOOL quiet;
@end

@implementation CVBoxWindowDelegate
- (void)windowWillClose:(NSNotification *)note {
    NSNumber *key = @(self.handle);
    NSWindow *w = boxWindows[key];
    if (w != nil) {
        ((VZVirtualMachineView *)w.contentView).virtualMachine = nil;
        [boxWindows removeObjectForKey:key];
    }
    if (!self.quiet) {
        goLoginBoxWindowClosed(self.handle);
    }
}
@end

double cvbox_backing_scale(void) {
    __block double s = 2;
    void (^read)(void) = ^{
        NSScreen *screen = [NSScreen mainScreen];
        if (screen != nil) s = screen.backingScaleFactor;
    };
    if ([NSThread isMainThread]) read(); else dispatch_sync(dispatch_get_main_queue(), read);
    return s;
}

// cvbox_keep_on_screen moves w onto the screen it overlaps most (the
// main screen if none) and shrinks it to fit that screen's visible frame.
static void cvbox_keep_on_screen(NSWindow *w) {
    NSRect f = w.frame;
    NSScreen *best = nil;
    CGFloat bestArea = 0;
    for (NSScreen *s in [NSScreen screens]) {
        NSRect i = NSIntersectionRect(f, s.visibleFrame);
        CGFloat area = i.size.width * i.size.height;
        if (area > bestArea) { bestArea = area; best = s; }
    }
    if (best == nil) best = [NSScreen mainScreen];
    if (best == nil) return;
    NSRect v = best.visibleFrame;
    f.size.width = MIN(f.size.width, v.size.width);
    f.size.height = MIN(f.size.height, v.size.height);
    f.origin.x = MIN(MAX(f.origin.x, NSMinX(v)), NSMaxX(v) - f.size.width);
    f.origin.y = MIN(MAX(f.origin.y, NSMinY(v)), NSMaxY(v) - f.size.height);
    [w setFrame:f display:NO];
}

int cvbox_window_open(void *machine, double width, double height, const char *title, uintptr_t handle) {
    id obj = (__bridge id)machine;
    if (![obj isKindOfClass:[VZVirtualMachine class]]) return -1;
    VZVirtualMachine *vm = (VZVirtualMachine *)obj;
    NSString *t = [NSString stringWithUTF8String:title ?: ""];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (boxWindows == nil) boxWindows = [[NSMutableDictionary alloc] init];
        NSRect frame = NSMakeRect(0, 0, width, height);
        NSWindowStyleMask style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                                  NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable;
        NSWindow *w = [[NSWindow alloc] initWithContentRect:frame
                                                  styleMask:style
                                                    backing:NSBackingStoreBuffered
                                                      defer:NO];
        w.releasedWhenClosed = NO;
        w.title = t;
        w.contentMinSize = NSMakeSize(480, 360);
        VZVirtualMachineView *view = [[VZVirtualMachineView alloc] initWithFrame:frame];
        view.capturesSystemKeys = NO;
        if (@available(macOS 14.0, *)) {
            view.automaticallyReconfiguresDisplay = YES;
        }
        view.virtualMachine = vm;
        w.contentView = view;
        CVBoxWindowDelegate *d = [[CVBoxWindowDelegate alloc] init];
        d.handle = handle;
        // NSWindow holds its delegate weakly: the window keeps it alive.
        objc_setAssociatedObject(w, "cvboxDelegate", d, OBJC_ASSOCIATION_RETAIN);
        w.delegate = d;
        boxWindows[@(handle)] = w;
        // Come back where the person last left it (macOS saves the frame
        // under this name), and always fully on a visible screen.
        [w center];
        [w setFrameUsingName:@"CVLoginBox"];
        w.frameAutosaveName = @"CVLoginBox";
        cvbox_keep_on_screen(w);
        [w makeKeyAndOrderFront:nil];
        [w makeFirstResponder:view];
        [NSApp activateIgnoringOtherApps:YES];
    });
    return 0;
}

void cvbox_window_close(uintptr_t handle) {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSWindow *w = boxWindows[@(handle)];
        if (w == nil) return;
        ((CVBoxWindowDelegate *)w.delegate).quiet = YES;
        [w close];
    });
}
