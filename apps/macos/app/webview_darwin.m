// The native macOS pieces behind the Wails windows: what Wails v3 has no
// option for. Wails owns the app, the windows, their web views, the pages'
// files and messages, and the main menu. Compiled with ARC.

#import <Cocoa/Cocoa.h>
#import <ServiceManagement/ServiceManagement.h>
#import <WebKit/WebKit.h>
#import <objc/runtime.h>
#include <stdlib.h>
#include <string.h>
#include "webview_darwin.h"
#include "_cgo_export.h"

static WKWebView *gMainView;
static WKWebView *gBuddyView;
static NSWindow *gMainWindow;
static NSPanel *gBuddyPanel;
static NSStatusItem *gStatus;
static NSToolbar *gToolbar;

// ---- Web view rules -------------------------------------------------------
//
// Wails loads any address a page navigates to, leaves target=_blank links
// dead, and keeps web data on disk. cv_install_guards changes that for every
// web view Wails makes, before it makes the first one.

static void openExternalIfAllowed(NSURL *u) {
    if (!u || !u.absoluteString) return;
    if (!goShouldOpenExternal((char *)u.absoluteString.UTF8String)) return;
    [[NSWorkspace sharedWorkspace] openURL:u];
}

// Only our own pages load in a window. A link the user clicked opens in the
// default browser when it is http or https. Everything else is cancelled.
static void guardNavigation(id self, SEL _cmd, WKWebView *wv, WKNavigationAction *a,
                            void (^decide)(WKNavigationActionPolicy)) {
    NSURL *u = a.request.URL;
    NSString *abs = u.absoluteString ?: @"";
    if (goAllowInAppNavigation((char *)abs.UTF8String)) {
        decide(WKNavigationActionPolicyAllow);
        return;
    }
    BOOL link = (a.navigationType == WKNavigationTypeLinkActivated);
    if (goOpenExternalOnLink((char *)abs.UTF8String, link ? 1 : 0)) {
        openExternalIfAllowed(u);
    }
    decide(WKNavigationActionPolicyCancel);
}

static WKWebView *guardNewWindow(id self, SEL _cmd, WKWebView *wv, WKWebViewConfiguration *cfg,
                                 WKNavigationAction *a, WKWindowFeatures *features) {
    openExternalIfAllowed(a.request.URL);
    return nil;
}

// Wails sets its scheme handler while it builds each web view's settings.
// That is the moment to pick a data store that never reaches the disk.
static void (*gOrigSetScheme)(id, SEL, id, NSString *);
static void guardSetScheme(WKWebViewConfiguration *self, SEL _cmd, id handler, NSString *scheme) {
    self.websiteDataStore = [WKWebsiteDataStore nonPersistentDataStore];
    gOrigSetScheme(self, _cmd, handler, scheme);
}

// The buddy floats over other apps: its first click must press the button,
// not only focus the panel.
static BOOL (*gOrigFirstMouse)(id, SEL, NSEvent *);
static BOOL guardFirstMouse(WKWebView *self, SEL _cmd, NSEvent *e) {
    if ([self.window isKindOfClass:[NSPanel class]]) return YES;
    return gOrigFirstMouse(self, _cmd, e);
}

static IMP replaceMethod(Class cls, SEL sel, IMP imp) {
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return NULL;
    IMP old = method_getImplementation(m);
    // Adds the method when cls only inherits it, so a parent class is never
    // changed.
    if (!class_addMethod(cls, sel, imp, method_getTypeEncoding(m))) {
        method_setImplementation(m, imp);
    }
    return old;
}

// rulesHold reports whether nav and ui, a web view's two delegates, answer
// with the rules above. Having some method there is not enough: a later Wails
// could give its web views another delegate with rules of its own.
static BOOL rulesHold(id nav, id ui) {
    SEL navSel = @selector(webView:decidePolicyForNavigationAction:decisionHandler:);
    SEL winSel = @selector(webView:createWebViewWithConfiguration:forNavigationAction:windowFeatures:);
    // WebKit asks this longer form instead of ours when there is one.
    if ([nav respondsToSelector:@selector(webView:decidePolicyForNavigationAction:preferences:decisionHandler:)]) return NO;
    return [nav respondsToSelector:navSel] && [nav methodForSelector:navSel] == (IMP)guardNavigation &&
           [ui respondsToSelector:winSel] && [ui methodForSelector:winSel] == (IMP)guardNewWindow;
}

static void allowAll(id self, SEL _cmd, WKWebView *wv, WKNavigationAction *a,
                     void (^decide)(WKNavigationActionPolicy)) {
    decide(WKNavigationActionPolicyAllow);
}

// checkRuleCheck proves rulesHold tells the delegates apart: Wails' own passes,
// and one with other navigation rules, or none, does not.
static const char *checkRuleCheck(Class wails) {
    id ours = [wails new];
    if (!rulesHold(ours, ours)) return "the rules are not on the Wails window class";
    static Class other;
    if (!other) {
        other = objc_allocateClassPair([NSObject class], "CVOtherRulesProbe", 0);
        if (!other) return "the rule check could not be tested";
        class_addMethod(other, @selector(webView:decidePolicyForNavigationAction:decisionHandler:),
                        (IMP)allowAll, "v@:@@@?");
        objc_registerClassPair(other);
    }
    id theirs = [other new];
    if (rulesHold(theirs, ours) || rulesHold(ours, theirs) || rulesHold(nil, nil)) {
        return "the rule check accepts a delegate that is not ours";
    }
    return NULL;
}

const char *cv_install_guards(void) {
    static BOOL done = NO;
    if (done) return NULL;
    Class wails = objc_getClass("WebviewWindowDelegate");
    if (!wails) return "the Wails window class is missing";
    SEL nav = @selector(webView:decidePolicyForNavigationAction:decisionHandler:);
    SEL win = @selector(webView:createWebViewWithConfiguration:forNavigationAction:windowFeatures:);
    // A later Wails that has its own rules here must be looked at first.
    if (class_getInstanceMethod(wails, nav) || class_getInstanceMethod(wails, win)) {
        return "Wails now has its own navigation rules";
    }
    if (!class_addMethod(wails, nav, (IMP)guardNavigation, "v@:@@@?") ||
        !class_addMethod(wails, win, (IMP)guardNewWindow, "@@:@@@@")) {
        return "the navigation rules could not be added";
    }
    gOrigSetScheme = (void (*)(id, SEL, id, NSString *))replaceMethod(
        [WKWebViewConfiguration class], @selector(setURLSchemeHandler:forURLScheme:), (IMP)guardSetScheme);
    gOrigFirstMouse = (BOOL (*)(id, SEL, NSEvent *))replaceMethod(
        [WKWebView class], @selector(acceptsFirstMouse:), (IMP)guardFirstMouse);
    if (!gOrigSetScheme || !gOrigFirstMouse) return "WebKit changed";
    const char *err = checkRuleCheck(wails);
    if (err) return err;
    done = YES;
    return NULL;
}

// cvViewOf returns the web view of a Wails window once the rules above are
// known to hold for it, or nil.
WKWebView *cvViewOf(NSWindow *w) {
    if (![w respondsToSelector:@selector(webView)]) return nil;
    WKWebView *v = [(id)w webView];
    if (![v isKindOfClass:[WKWebView class]]) return nil;
    if (v.configuration.websiteDataStore.persistent) return nil;
    if (!rulesHold(v.navigationDelegate, v.UIDelegate)) return nil;
    if (@available(macOS 13.3, *)) v.inspectable = NO; // Wails turns it on unless built with -tags production
    v.frame = v.superview.bounds; // Wails makes it one point larger than the window
    return v;
}

// ---- Menu bar item --------------------------------------------------------

@interface CVStatusTarget : NSObject <NSMenuDelegate>
@end

@implementation CVStatusTarget
- (void)openMain:(id)sender { goOpenMain(); }
- (void)openSettings:(id)sender { goOpenSettings(); }
- (void)showBuddy:(id)sender { goShowBuddy(); }
- (void)lockAll:(id)sender { goLockAll(); }
- (void)quitApp:(id)sender { [NSApp terminate:nil]; }
- (void)lockVault:(NSMenuItem *)sender {
    NSString *name = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : @"";
    goLockVault((char *)name.UTF8String);
}
- (void)unlockVault:(NSMenuItem *)sender {
    NSString *name = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : @"";
    goUnlockVault((char *)name.UTF8String);
}
- (void)menuWillOpen:(NSMenu *)menu { goRefreshMenu(); }
// Wails reports sleep, but not the locked screen.
- (void)screenLocked:(NSNotification *)note {
    goSleepOrLock((char *)note.name.UTF8String);
}
@end

static CVStatusTarget *gDelegate;

// lockImage reads svg, the logo as MenuIcon drew it. If it cannot be read, the
// system's padlock stands in, so the state always shows.
static NSImage *lockImage(id svg, BOOL open) {
    NSString *s = [svg isKindOfClass:[NSString class]] ? svg : @"";
    NSString *says = open ? @"A vault is open" : @"Vaults locked";
    NSImage *img = s.length > 0 ? [[NSImage alloc] initWithData:[s dataUsingEncoding:NSUTF8StringEncoding]] : nil;
    if (img.valid && img.size.width > 0) {
        img.size = NSMakeSize(18, 18);
        img.accessibilityDescription = says;
    } else {
        img = [NSImage imageWithSystemSymbolName:open ? @"lock.open.fill" : @"lock.fill" accessibilityDescription:says];
    }
    img.template = YES;
    return img;
}

static void setStatusImage(NSImage *img) {
    if (!gStatus.button || !img) return;
    gStatus.button.image = img;
    gStatus.button.imagePosition = NSImageLeft;
}

// applyStatusImage shows svg in the menu bar, after a quarter second of
// frames when the lock opens or shuts. A newer state always replaces it.
static void applyStatusImage(BOOL open, id svg, NSArray *frames) {
    static NSString *shown = nil;
    static NSImage *settled = nil;
    static NSTimer *timer = nil;
    if (!gStatus.button) return;
    BOOL same = [svg isKindOfClass:[NSString class]] && [svg isEqualToString:shown];
    if (!same) {
        shown = [svg isKindOfClass:[NSString class]] ? [svg copy] : nil;
        settled = lockImage(svg, open);
    }
    if ([frames isKindOfClass:[NSArray class]] && frames.count > 0 && !NSWorkspace.sharedWorkspace.accessibilityDisplayShouldReduceMotion) {
        NSMutableArray<NSImage *> *left = [NSMutableArray array];
        for (id f in frames) {
            NSImage *img = lockImage(f, open);
            if (img) [left addObject:img];
        }
        [timer invalidate];
        timer = [NSTimer timerWithTimeInterval:0.035 repeats:YES block:^(NSTimer *t) {
            if (left.count > 0) {
                setStatusImage(left.firstObject);
                [left removeObjectAtIndex:0];
                return;
            }
            [t invalidate];
            setStatusImage(settled);
        }];
        [NSRunLoop.mainRunLoop addTimer:timer forMode:NSRunLoopCommonModes];
        return;
    }
    if (!same && !timer.valid) setStatusImage(settled);
}

static void rebuildMenu(NSString *json) {
    NSData *data = [json dataUsingEncoding:NSUTF8StringEncoding];
    id obj = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    NSDictionary *root = [obj isKindOfClass:[NSDictionary class]] ? obj : @{};

    BOOL menuBar = YES;
    if (root[@"menuBar"] != nil) menuBar = [root[@"menuBar"] boolValue];
    if (gStatus) gStatus.visible = menuBar;

    BOOL anyOpen = [root[@"anyOpen"] boolValue];
    applyStatusImage(anyOpen, root[@"icon"], root[@"frames"]);
    NSString *soonest = [root[@"soonest"] isKindOfClass:[NSString class]] ? root[@"soonest"] : @"";
    if (gStatus.button) {
        gStatus.button.title = soonest;
        if (soonest.length > 0) {
            gStatus.button.font = [NSFont monospacedDigitSystemFontOfSize:[NSFont systemFontSize] weight:NSFontWeightRegular];
        }
    }

    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"Credential Vault"];
    menu.delegate = gDelegate;

    NSString *count = [root[@"countLine"] isKindOfClass:[NSString class]] ? root[@"countLine"] : @"0 open · 0 locked";
    NSMenuItem *countItem = [[NSMenuItem alloc] initWithTitle:count action:nil keyEquivalent:@""];
    countItem.enabled = NO;
    [menu addItem:countItem];

    NSArray *vaults = root[@"vaults"];
    if ([vaults isKindOfClass:[NSArray class]] && vaults.count > 0) {
        [menu addItem:[NSMenuItem separatorItem]];
        for (id raw in vaults) {
            if (![raw isKindOfClass:[NSDictionary class]]) continue;
            NSDictionary *itemDict = raw;
            NSString *name = [itemDict[@"name"] isKindOfClass:[NSString class]] ? itemDict[@"name"] : @"";
            NSString *title = [itemDict[@"title"] isKindOfClass:[NSString class]] ? itemDict[@"title"] : name;
            NSString *action = [itemDict[@"action"] isKindOfClass:[NSString class]] ? itemDict[@"action"] : @"";
            NSString *verb = [action isEqualToString:@"lock"] ? @"Lock" : @"Unlock";
            NSString *rowTitle = [NSString stringWithFormat:@"%@    %@", title, verb];
            SEL sel = [action isEqualToString:@"lock"] ? @selector(lockVault:) : @selector(unlockVault:);
            NSMenuItem *mi = [[NSMenuItem alloc] initWithTitle:rowTitle action:sel keyEquivalent:@""];
            mi.target = gDelegate;
            mi.representedObject = name;
            mi.enabled = YES;
            mi.image = lockImage(itemDict[@"icon"], [action isEqualToString:@"lock"]);
            [menu addItem:mi];
        }
    } else {
        NSMenuItem *empty = [[NSMenuItem alloc] initWithTitle:@"No vaults" action:nil keyEquivalent:@""];
        empty.enabled = NO;
        [menu addItem:empty];
    }
    [menu addItem:[NSMenuItem separatorItem]];
    NSMenuItem *open = [[NSMenuItem alloc] initWithTitle:@"Open" action:@selector(openMain:) keyEquivalent:@""];
    open.target = gDelegate;
    [menu addItem:open];
    if ([root[@"showBuddy"] boolValue]) {
        NSMenuItem *buddy = [[NSMenuItem alloc] initWithTitle:@"Show vault buddy" action:@selector(showBuddy:) keyEquivalent:@""];
        buddy.target = gDelegate;
        [menu addItem:buddy];
    }
    NSMenuItem *settings = [[NSMenuItem alloc] initWithTitle:@"Settings…" action:@selector(openSettings:) keyEquivalent:@""];
    settings.target = gDelegate;
    [menu addItem:settings];
    NSMenuItem *lock = [[NSMenuItem alloc] initWithTitle:@"Lock all" action:@selector(lockAll:) keyEquivalent:@""];
    lock.target = gDelegate;
    lock.enabled = anyOpen;
    [menu addItem:lock];
    [menu addItem:[NSMenuItem separatorItem]];
    NSMenuItem *quit = [[NSMenuItem alloc] initWithTitle:@"Quit" action:@selector(quitApp:) keyEquivalent:@"q"];
    quit.target = gDelegate;
    [menu addItem:quit];
    gStatus.menu = menu;
}

// ---- Buddy place and window theme -----------------------------------------

// The buddy keeps its place: its top-left corner is saved whenever it is
// dragged and restored at start. It is always kept whole on a visible
// screen, so an unplugged display or a new resolution cannot strand it.
static NSString *const kBuddyTopLeft = @"CVBuddyTopLeft";
// gBuddyPillX is how far the pill sits from the panel's left edge: 0 unless
// the bubble is out on the pill's left.
static double gBuddyPillX = 0;
// gBuddyPillY is how far the panel was raised so that what is out beside the
// pill, or the grid, ends above the bottom of the screen.
static double gBuddyPillY = 0;

static NSScreen *buddyScreenFor(NSRect f) {
    NSScreen *best = nil;
    double bestArea = 0;
    for (NSScreen *sc in [NSScreen screens]) {
        NSRect i = NSIntersectionRect(f, sc.visibleFrame);
        double area = i.size.width * i.size.height;
        if (area > bestArea) { bestArea = area; best = sc; }
    }
    if (best) return best;
    // Wholly off every screen: take the one nearest the panel's centre.
    NSPoint c = NSMakePoint(NSMidX(f), NSMidY(f));
    double bestD = INFINITY;
    for (NSScreen *sc in [NSScreen screens]) {
        NSRect v = sc.visibleFrame;
        double dx = c.x < NSMinX(v) ? NSMinX(v) - c.x : (c.x > NSMaxX(v) ? c.x - NSMaxX(v) : 0);
        double dy = c.y < NSMinY(v) ? NSMinY(v) - c.y : (c.y > NSMaxY(v) ? c.y - NSMaxY(v) : 0);
        double d = dx * dx + dy * dy;
        if (d < bestD) { bestD = d; best = sc; }
    }
    return best ? best : [NSScreen mainScreen];
}

static NSRect buddyClamp(NSRect f) {
    NSScreen *sc = buddyScreenFor(f);
    if (!sc) return f;
    NSRect v = sc.visibleFrame;
    if (f.size.width > v.size.width) f.size.width = v.size.width;
    if (f.size.height > v.size.height) f.size.height = v.size.height;
    if (NSMinX(f) < NSMinX(v)) f.origin.x = NSMinX(v);
    if (NSMaxX(f) > NSMaxX(v)) f.origin.x = NSMaxX(v) - f.size.width;
    if (NSMinY(f) < NSMinY(v)) f.origin.y = NSMinY(v);
    if (NSMaxY(f) > NSMaxY(v)) f.origin.y = NSMaxY(v) - f.size.height;
    return f;
}

static void buddyKeepOnScreen(void) {
    if (!gBuddyPanel) return;
    NSRect f = gBuddyPanel.frame;
    NSRect c = buddyClamp(f);
    if (!NSEqualRects(f, c)) [gBuddyPanel setFrame:c display:YES];
}

static void buddySavePlace(void) {
    if (!gBuddyPanel) return;
    NSRect f = gBuddyPanel.frame;
    [[NSUserDefaults standardUserDefaults] setObject:@[ @(NSMinX(f) + gBuddyPillX), @(NSMaxY(f) - gBuddyPillY) ] forKey:kBuddyTopLeft];
}

static void buddyRestorePlace(void) {
    if (!gBuddyPanel) return;
    NSRect f = gBuddyPanel.frame;
    gBuddyPillX = 0;
    gBuddyPillY = 0;
    f.size = NSMakeSize(68, NSHeight(f));
    id saved = [[NSUserDefaults standardUserDefaults] objectForKey:kBuddyTopLeft];
    if ([saved isKindOfClass:[NSArray class]] && [saved count] == 2) {
        f.origin.x = [saved[0] doubleValue];
        f.origin.y = [saved[1] doubleValue] - f.size.height;
    } else {
        NSRect v = [NSScreen mainScreen].visibleFrame;
        f.origin = NSMakePoint(NSMinX(v) + 40, NSMinY(v) + 80);
    }
    [gBuddyPanel setFrame:buddyClamp(f) display:NO];
}


// applyWindowTheme matches the main window to the page's theme: its
// background is the theme's --bg (ui/src/tokens.css), so the title bar area
// and resizing never show another colour. appearanceName is Aqua or
// DarkAqua for a theme the user picked, or nil for "Match the Mac": the
// window then follows the system, so the page's prefers-color-scheme still
// sees the real Mac appearance.
static void applyWindowTheme(NSAppearanceName appearanceName, BOOL dark) {
    gMainWindow.appearance = appearanceName ? [NSAppearance appearanceNamed:appearanceName] : nil;
    gMainWindow.backgroundColor = dark
        ? [NSColor colorWithSRGBRed:0x11/255.0 green:0x14/255.0 blue:0x18/255.0 alpha:1]
        : [NSColor colorWithSRGBRed:0xf4/255.0 green:0xf7/255.0 blue:0xf5/255.0 alpha:1];
}

void cv_set_menu(const char *json) {
    NSString *s = [NSString stringWithUTF8String:json ? json : "{}"];
    dispatch_async(dispatch_get_main_queue(), ^{
        rebuildMenu(s);
    });
}

void cv_set_menubar(int show) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gStatus) gStatus.visible = show ? YES : NO;
    });
}

int cv_set_login_item(int on, char **errOut) {
    if (errOut) *errOut = NULL;
    if (@available(macOS 13.0, *)) {
        SMAppService *svc = [SMAppService mainAppService];
        NSError *err = nil;
        BOOL ok = YES;
        if (on) {
            if (svc.status != SMAppServiceStatusEnabled) {
                ok = [svc registerAndReturnError:&err];
            }
        } else {
            if (svc.status != SMAppServiceStatusNotRegistered &&
                svc.status != SMAppServiceStatusNotFound) {
                ok = [svc unregisterAndReturnError:&err];
            }
        }
        if (!ok) {
            if (errOut) {
                NSString *msg = err.localizedDescription ?: @"SMAppService failed";
                *errOut = strdup(msg.UTF8String);
            }
            return 1;
        }
        return 0;
    }
    if (errOut) *errOut = strdup("SMAppService needs macOS 13");
    return 1;
}

// ---- Windows --------------------------------------------------------------

void cv_main_theme(int followMac, int dark) {
    dispatch_async(dispatch_get_main_queue(), ^{
        applyWindowTheme(followMac ? nil : (dark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua), dark ? YES : NO);
    });
}

void cv_main_close(void) {
    dispatch_async(dispatch_get_main_queue(), ^{ [gMainWindow close]; });
}

// A page loaded while the window is already full screen still needs the
// class the full-screen notification would have set.
void cv_main_loaded(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gMainWindow.styleMask & NSWindowStyleMaskFullScreen) {
            [gMainView evaluateJavaScript:@"document.documentElement.classList.add('fullscreen')" completionHandler:nil];
        }
    });
}

void cv_buddy_keep_on_screen(void) {
    dispatch_async(dispatch_get_main_queue(), ^{ buddyKeepOnScreen(); });
}

void cv_buddy_move(double dx, double dy) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gBuddyPanel) return;
        NSRect f = gBuddyPanel.frame;
        gBuddyPillY = 0; // the person puts it here
        f.origin = NSMakePoint(f.origin.x + dx, f.origin.y - dy);
        [gBuddyPanel setFrame:buddyClamp(f) display:YES];
        buddySavePlace();
    });
}

void cv_buddy_size(double w, double h) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gBuddyPanel) return;
        NSRect f = gBuddyPanel.frame;
        double top = NSMaxY(f) - gBuddyPillY;
        gBuddyPillY = 0;
        // The bubble went away: the panel shrinks back onto the pill.
        f.origin.x += gBuddyPillX;
        gBuddyPillX = 0;
        f.size = NSMakeSize(w, h);
        f.origin.y = top - h;
        [gBuddyPanel setFrame:buddyClamp(f) display:YES];
    });
}

// The bubble is out: grow the panel toward the side with room and keep the
// pill where it is.
void cv_buddy_bubble(double w, double h, double pw) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gBuddyPanel) return;
        NSRect f = gBuddyPanel.frame;
        double pillLeft = NSMinX(f) + gBuddyPillX;
        double top = NSMaxY(f) - gBuddyPillY;
        NSRect pillRect = NSMakeRect(pillLeft, top - h, pw, h);
        NSRect v = buddyScreenFor(pillRect).visibleFrame;
        // Like k8s buddy: the bubble opens toward the middle of the screen,
        // so a pill on the right half shows it on its left and vice versa.
        BOOL left = pillLeft + pw / 2 > NSMidX(v);
        gBuddyPillX = left ? w - pw : 0;
        gBuddyPillY = MAX(0, MIN(NSMinY(v) - (top - h), NSMaxY(v) - top));
        f = NSMakeRect(pillLeft - gBuddyPillX, top - h + gBuddyPillY, w, h);
        [gBuddyPanel setFrame:f display:YES];
        NSString *js = left ? @"window.__cvBuddySide && window.__cvBuddySide('left')" : @"window.__cvBuddySide && window.__cvBuddySide('right')";
        [gBuddyView evaluateJavaScript:js completionHandler:nil];
    });
}

static void setUpMain(void) {
    // Like Spotify or Slack: the page's own top bar is the title bar. The
    // page runs under a transparent title bar, the system's window buttons
    // stay, and an empty unified toolbar makes the bar 52 pt tall (the
    // page's .topbar) with the buttons centered in it.
    [gMainView.configuration.userContentController addUserScript:
        [[WKUserScript alloc] initWithSource:@"document.documentElement.classList.add('mac-titlebar')"
                               injectionTime:WKUserScriptInjectionTimeAtDocumentStart
                            forMainFrameOnly:YES]];
    // The native prompts find this window by its "cv.main" toolbar to take
    // its appearance (the user's theme): keep the identifier. Wails would
    // name it itself.
    gToolbar = [[NSToolbar alloc] initWithIdentifier:@"cv.main"];
    gToolbar.showsBaselineSeparator = NO;
    gMainWindow.toolbar = gToolbar;
    gMainWindow.toolbarStyle = NSWindowToolbarStyleUnified;
    gMainWindow.movableByWindowBackground = NO;
    gMainWindow.opaque = YES;
    // Closing only puts the window away.
    gMainWindow.releasedWhenClosed = NO;
    // Until the page says which theme it shows ("theme:..."), follow the
    // Mac's appearance and use the default (dark) theme's --bg.
    applyWindowTheme(nil, YES);
    [gMainWindow setContentSize:NSMakeSize(860, 600)];
    [gMainWindow center];
    // Full screen, like Electron's hiddenInset: the toolbar comes off before
    // entering (macOS otherwise leaves a blank band over the page's bar) and
    // back on after leaving. The window buttons hide in full screen, so the
    // page's bar drops their room.
    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    [nc addObserverForName:NSWindowWillEnterFullScreenNotification object:gMainWindow
                     queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *n) {
        gMainWindow.toolbar = nil;
        [gMainView evaluateJavaScript:@"document.documentElement.classList.add('fullscreen')" completionHandler:nil];
    }];
    [nc addObserverForName:NSWindowDidExitFullScreenNotification object:gMainWindow
                     queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *n) {
        gMainWindow.toolbar = gToolbar;
        [gMainView evaluateJavaScript:@"document.documentElement.classList.remove('fullscreen')" completionHandler:nil];
    }];
}

static void setUpBuddy(void) {
    // The page draws the card: nothing behind it.
    [gBuddyView setValue:@NO forKey:@"drawsBackground"];
    gBuddyPanel.movableByWindowBackground = NO;
    gBuddyPanel.releasedWhenClosed = NO;
    // The pill's own size, so restoring its place never clamps a frame
    // wider than the pill (which used to push it left on every start).
    [gBuddyPanel setContentSize:NSMakeSize(68, 120)];
    buddyRestorePlace();
    // A display unplugged or a resolution change: pull it back on screen.
    [[NSNotificationCenter defaultCenter] addObserverForName:NSApplicationDidChangeScreenParametersNotification
                                                      object:nil
                                                       queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification *n) { buddyKeepOnScreen(); }];
}

const char *cv_adopt(void *mainWindow, void *buddyPanel) {
    gMainWindow = (__bridge NSWindow *)mainWindow;
    NSWindow *b = (__bridge NSWindow *)buddyPanel;
    if (!gMainWindow || ![b isKindOfClass:[NSPanel class]]) return "a window is missing";
    gBuddyPanel = (NSPanel *)b;
    gMainView = cvViewOf(gMainWindow);
    gBuddyView = cvViewOf(gBuddyPanel);
    if (!gMainView || !gBuddyView) return "a window does not follow the web view rules";
    setUpMain();
    setUpBuddy();

    gDelegate = [CVStatusTarget new];
    [[NSDistributedNotificationCenter defaultCenter] addObserver:gDelegate
                                                        selector:@selector(screenLocked:)
                                                            name:@"com.apple.screenIsLocked"
                                                          object:nil];
    gStatus = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    gStatus.button.title = @"";
    rebuildMenu(@"{\"vaults\":[],\"countLine\":\"0 open · 0 locked\",\"menuBar\":true,\"anyOpen\":false,\"soonest\":\"\"}");
    return NULL;
}
