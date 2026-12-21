// WKWebView shell for Credential Vault. Assets come from a WKURLSchemeHandler
// for "cv" backed by Go ServeUI. The page talks to Go only through the
// WKScriptMessageHandler named "cv". Compiled with ARC.

#import <Cocoa/Cocoa.h>
#import <ServiceManagement/ServiceManagement.h>
#import <WebKit/WebKit.h>
#include <stdlib.h>
#include <string.h>
#include "webview_darwin.h"
#include "_cgo_export.h"

static WKWebView *gMainView;
static WKWebView *gBuddyView;
static NSWindow *gMainWindow;
static NSPanel *gBuddyPanel;
static NSStatusItem *gStatus;
static NSString *gCSP;
static NSString *gUIDir;

@interface CVSchemeHandler : NSObject <WKURLSchemeHandler>
@end

@implementation CVSchemeHandler
- (void)webView:(WKWebView *)wv startURLSchemeTask:(id<WKURLSchemeTask>)task {
    NSURL *u = task.request.URL;
    int status = 404, n = 0;
    char *mime = NULL;
    const char *url = u.absoluteString ? u.absoluteString.UTF8String : "";
    void *body = goServeAsset((char *)url, (char *)gUIDir.UTF8String, &n, &mime, &status);
    NSData *data = body ? [NSData dataWithBytesNoCopy:body length:(NSUInteger)n freeWhenDone:YES] : [NSData data];
    NSString *ct = mime ? [NSString stringWithUTF8String:mime] : @"text/plain";
    if (mime) free(mime);
    NSDictionary *h = @{
        @"Content-Type" : ct,
        @"Content-Length" : [NSString stringWithFormat:@"%lu", (unsigned long)data.length],
        @"Content-Security-Policy" : gCSP,
        @"X-Content-Type-Options" : @"nosniff",
        @"Cache-Control" : @"no-store",
    };
    NSHTTPURLResponse *resp = [[NSHTTPURLResponse alloc] initWithURL:u statusCode:status HTTPVersion:@"HTTP/1.1" headerFields:h];
    [task didReceiveResponse:resp];
    [task didReceiveData:data];
    [task didFinish];
}
- (void)webView:(WKWebView *)wv stopURLSchemeTask:(id<WKURLSchemeTask>)task {}
@end

static void openExternalIfAllowed(NSURL *u) {
    if (!u || !u.absoluteString) return;
    if (!goShouldOpenExternal((char *)u.absoluteString.UTF8String)) return;
    [[NSWorkspace sharedWorkspace] openURL:u];
}

@interface CVBridge : NSObject <WKScriptMessageHandler, WKNavigationDelegate, WKUIDelegate>
@end

@implementation CVBridge
- (void)userContentController:(WKUserContentController *)ucc
      didReceiveScriptMessage:(WKScriptMessage *)message {
    id body = message.body;
    NSData *json = nil;
    if ([body isKindOfClass:[NSString class]]) {
        json = [(NSString *)body dataUsingEncoding:NSUTF8StringEncoding];
    } else if ([NSJSONSerialization isValidJSONObject:body]) {
        json = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
    }
    if (!json) return;
    NSString *origin = [NSString stringWithFormat:@"%@://%@",
                        message.frameInfo.securityOrigin.protocol,
                        message.frameInfo.securityOrigin.host];
    NSString *s = [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding];
    goHandleMessage((char *)origin.UTF8String, message.frameInfo.isMainFrame ? 1 : 0, (char *)s.UTF8String);
}
- (void)webView:(WKWebView *)wv decidePolicyForNavigationAction:(WKNavigationAction *)a
    decisionHandler:(void (^)(WKNavigationActionPolicy))decide {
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
- (void)webView:(WKWebView *)wv didFinishNavigation:(WKNavigation *)nav {
    // A page loaded while the window is already full screen still needs the
    // class the full-screen notification would have set.
    if (wv == gMainView && (gMainWindow.styleMask & NSWindowStyleMaskFullScreen)) {
        [wv evaluateJavaScript:@"document.documentElement.classList.add('fullscreen')" completionHandler:nil];
    }
}
- (WKWebView *)webView:(WKWebView *)webView
    createWebViewWithConfiguration:(WKWebViewConfiguration *)configuration
               forNavigationAction:(WKNavigationAction *)navigationAction
                    windowFeatures:(WKWindowFeatures *)windowFeatures {
    openExternalIfAllowed(navigationAction.request.URL);
    return nil;
}
- (void)webView:(WKWebView *)webView
    runOpenPanelWithParameters:(WKOpenPanelParameters *)parameters
              initiatedByFrame:(WKFrameInfo *)frame
             completionHandler:(void (^)(NSArray<NSURL *> *_Nullable URLs))completionHandler {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.canChooseFiles = YES;
    panel.canChooseDirectories = NO;
    panel.allowsMultipleSelection = parameters.allowsMultipleSelection;
    panel.canCreateDirectories = NO;
    NSWindow *win = webView.window ?: gMainWindow;
    void (^done)(NSModalResponse) = ^(NSModalResponse result) {
        if (result == NSModalResponseOK) {
            completionHandler(panel.URLs);
        } else {
            completionHandler(nil);
        }
    };
    if (win) {
        [panel beginSheetModalForWindow:win completionHandler:done];
    } else {
        done([panel runModal]);
    }
}
@end

@interface CVAppDelegate : NSObject <NSApplicationDelegate, NSMenuDelegate>
@end

@implementation CVAppDelegate
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    return NO;
}
- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)sender {
    goShutdown();
    return NSTerminateNow;
}
- (BOOL)applicationShouldHandleReopen:(NSApplication *)sender hasVisibleWindows:(BOOL)flag {
    [gMainWindow makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
    return YES;
}
- (void)openMain:(id)sender {
    [gMainWindow makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}
- (void)openSettings:(id)sender {
    cv_open_settings();
}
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
- (void)sleepOrLock:(NSNotification *)note {
    NSString *name = note.name ?: @"";
    goSleepOrLock((char *)name.UTF8String);
}
@end

// The buddy keeps its place: its top-left corner is saved whenever it is
// dragged and restored at start. It is always kept whole on a visible
// screen, so an unplugged display or a new resolution cannot strand it.
static NSString *const kBuddyTopLeft = @"CVBuddyTopLeft";
// gBuddyPillX is how far the pill sits from the panel's left edge: 0 unless
// the bubble is out on the pill's left.
static double gBuddyPillX = 0;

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
    [[NSUserDefaults standardUserDefaults] setObject:@[ @(NSMinX(f) + gBuddyPillX), @(NSMaxY(f)) ] forKey:kBuddyTopLeft];
}

static void buddyRestorePlace(void) {
    if (!gBuddyPanel) return;
    NSRect f = gBuddyPanel.frame;
    gBuddyPillX = 0;
    f.size = NSMakeSize(80, NSHeight(f));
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

// CVWindowMessages takes the window commands the pages may send. It never
// reaches Go or the bridge:
//   "openMain"            the buddy's Open button and header double-click
//   "dragMain"            mouse-down on the main window's top bar: drag the window
//   "titlebarDoubleClick" double-click on that bar: zoom or minimize, as set in System Settings
//   "theme:light" / "theme:dark"                the theme the user picked
//   "theme:system:light" / "theme:system:dark"  "Match the Mac", as it resolved
//   "hideBuddy"           the buddy's close button
//   "moveBuddy:dx:dy"     drag by the buddy's header, in screen points
//   "buddySize:w:h"       the buddy card's size, so the panel fits it
@interface CVWindowMessages : NSObject <WKScriptMessageHandler>
@end

@implementation CVWindowMessages
- (void)userContentController:(WKUserContentController *)ucc
      didReceiveScriptMessage:(WKScriptMessage *)message {
    if (![message.body isKindOfClass:[NSString class]]) return;
    if (![message.frameInfo.securityOrigin.protocol isEqualToString:@"cv"]) return;
    NSString *body = (NSString *)message.body;
    if ([body isEqualToString:@"openMain"]) {
        [gMainWindow makeKeyAndOrderFront:nil];
        [NSApp activateIgnoringOtherApps:YES];
        return;
    }
    if (message.webView == gMainView) {
        if ([body isEqualToString:@"dragMain"]) {
            // The page posts this from its mousedown handler, so the event
            // being handled is still that press. Anything else is ignored.
            NSEvent *e = NSApp.currentEvent;
            if (e && e.window == gMainWindow &&
                (e.type == NSEventTypeLeftMouseDown || e.type == NSEventTypeLeftMouseDragged)) {
                [gMainWindow performWindowDragWithEvent:e];
            }
        } else if ([body isEqualToString:@"theme:light"]) {
            applyWindowTheme(NSAppearanceNameAqua, NO);
        } else if ([body isEqualToString:@"theme:dark"]) {
            applyWindowTheme(NSAppearanceNameDarkAqua, YES);
        } else if ([body isEqualToString:@"theme:system:light"]) {
            applyWindowTheme(nil, NO);
        } else if ([body isEqualToString:@"theme:system:dark"]) {
            applyWindowTheme(nil, YES);
        } else if ([body isEqualToString:@"titlebarDoubleClick"]) {
            NSString *action = [[NSUserDefaults standardUserDefaults] stringForKey:@"AppleActionOnDoubleClick"];
            if ([action isEqualToString:@"None"]) return;
            if ([action isEqualToString:@"Minimize"]) {
                [gMainWindow performMiniaturize:nil];
            } else {
                [gMainWindow performZoom:nil];
            }
        }
        return;
    }
    if (message.webView != gBuddyView || !gBuddyPanel) return;
    if ([body isEqualToString:@"hideBuddy"]) {
        [gBuddyPanel orderOut:nil];
        return;
    }
    NSArray<NSString *> *parts = [body componentsSeparatedByString:@":"];
    if (parts.count == 4 && [parts[0] isEqualToString:@"buddyBubble"]) {
        // The bubble is out: grow the panel toward the side with room and
        // keep the pill where it is.
        double w = parts[1].doubleValue, h = parts[2].doubleValue, pw = parts[3].doubleValue;
        if (w < 80 || w > 600 || h < 40 || h > 1200 || pw < 40 || pw > w) return;
        NSRect f = gBuddyPanel.frame;
        double pillLeft = NSMinX(f) + gBuddyPillX;
        double top = NSMaxY(f);
        NSRect pillRect = NSMakeRect(pillLeft, top - h, pw, h);
        NSRect v = buddyScreenFor(pillRect).visibleFrame;
        // Like k8s buddy: the bubble opens toward the middle of the screen,
        // so a pill on the right half shows it on its left and vice versa.
        BOOL left = pillLeft + pw / 2 > NSMidX(v);
        gBuddyPillX = left ? w - pw : 0;
        f = NSMakeRect(pillLeft - gBuddyPillX, top - h, w, h);
        [gBuddyPanel setFrame:f display:YES];
        NSString *js = left ? @"window.__cvBuddySide && window.__cvBuddySide('left')" : @"window.__cvBuddySide && window.__cvBuddySide('right')";
        [gBuddyView evaluateJavaScript:js completionHandler:nil];
        return;
    }
    if (parts.count != 3) return;
    double a = parts[1].doubleValue;
    double b = parts[2].doubleValue;
    if ([parts[0] isEqualToString:@"moveBuddy"]) {
        if (fabs(a) > 2000 || fabs(b) > 2000) return;
        NSRect f = gBuddyPanel.frame;
        f.origin = NSMakePoint(f.origin.x + a, f.origin.y - b);
        [gBuddyPanel setFrame:buddyClamp(f) display:YES];
        buddySavePlace();
    } else if ([parts[0] isEqualToString:@"buddySize"]) {
        if (a < 80 || a > 600 || b < 40 || b > 1200) return;
        NSRect f = gBuddyPanel.frame;
        double top = NSMaxY(f);
        // The bubble went away: the panel shrinks back onto the pill.
        f.origin.x += gBuddyPillX;
        gBuddyPillX = 0;
        f.size = NSMakeSize(a, b);
        f.origin.y = top - b;
        [gBuddyPanel setFrame:buddyClamp(f) display:YES];
    }
}
@end

static CVWindowMessages *gWindowMessages;
static CVBridge *gBridge;
static CVSchemeHandler *gScheme;
static CVAppDelegate *gDelegate;

// CVBuddyPanel is the frameless floating buddy. A borderless panel cannot
// become key by default; it must, or the first click on a button is lost.
@interface CVBuddyPanel : NSPanel
@end
@implementation CVBuddyPanel
- (BOOL)canBecomeKeyWindow { return YES; }
@end

// CVFirstClickWebView takes the first click on an inactive window as a
// real click. The buddy floats over other apps, so without this its first
// press only focused the panel and Unlock needed a second click.
@interface CVFirstClickWebView : WKWebView
@end
@implementation CVFirstClickWebView
- (BOOL)acceptsFirstMouse:(NSEvent *)event { return YES; }
@end

static WKWebView *makeViewOf(Class cls, NSRect frame);
static WKWebView *makeView(NSRect frame) { return makeViewOf([WKWebView class], frame); }

static WKWebView *makeViewOf(Class cls, NSRect frame) {
    WKWebViewConfiguration *cfg = [WKWebViewConfiguration new];
    [cfg setURLSchemeHandler:gScheme forURLScheme:@"cv"];
    [cfg.userContentController addScriptMessageHandler:gBridge name:@"cv"];
    [cfg.userContentController addScriptMessageHandler:gWindowMessages name:@"cvwin"];
    cfg.websiteDataStore = [WKWebsiteDataStore nonPersistentDataStore];
    WKWebView *view = [[cls alloc] initWithFrame:frame configuration:cfg];
    view.navigationDelegate = gBridge;
    view.UIDelegate = gBridge;
    return view;
}

static NSMenuItem *item(NSString *title, SEL sel, NSString *key) {
    NSMenuItem *mi = [[NSMenuItem alloc] initWithTitle:title action:sel keyEquivalent:key ?: @""];
    return mi;
}

static void installMainMenu(void) {
    NSMenu *bar = [[NSMenu alloc] initWithTitle:@""];

    NSMenuItem *appItem = [[NSMenuItem alloc] initWithTitle:@"Credential Vault" action:nil keyEquivalent:@""];
    NSMenu *appMenu = [[NSMenu alloc] initWithTitle:@"Credential Vault"];
    [appMenu addItem:item(@"About Credential Vault", @selector(orderFrontStandardAboutPanel:), @"")];
    [appMenu addItem:[NSMenuItem separatorItem]];
    NSMenuItem *settings = item(@"Settings…", @selector(openSettings:), @",");
    settings.target = gDelegate;
    [appMenu addItem:settings];
    [appMenu addItem:[NSMenuItem separatorItem]];
    [appMenu addItem:item(@"Hide Credential Vault", @selector(hide:), @"h")];
    NSMenuItem *hideOthers = item(@"Hide Others", @selector(hideOtherApplications:), @"h");
    hideOthers.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagOption;
    [appMenu addItem:hideOthers];
    [appMenu addItem:item(@"Show All", @selector(unhideAllApplications:), @"")];
    [appMenu addItem:[NSMenuItem separatorItem]];
    NSMenuItem *quit = item(@"Quit Credential Vault", @selector(quitApp:), @"q");
    quit.target = gDelegate;
    [appMenu addItem:quit];
    appItem.submenu = appMenu;
    [bar addItem:appItem];

    NSMenuItem *editItem = [[NSMenuItem alloc] initWithTitle:@"Edit" action:nil keyEquivalent:@""];
    NSMenu *edit = [[NSMenu alloc] initWithTitle:@"Edit"];
    [edit addItem:item(@"Undo", @selector(undo:), @"z")];
    NSMenuItem *redo = item(@"Redo", @selector(redo:), @"z");
    redo.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagShift;
    [edit addItem:redo];
    [edit addItem:[NSMenuItem separatorItem]];
    [edit addItem:item(@"Cut", @selector(cut:), @"x")];
    [edit addItem:item(@"Copy", @selector(copy:), @"c")];
    [edit addItem:item(@"Paste", @selector(paste:), @"v")];
    [edit addItem:item(@"Select All", @selector(selectAll:), @"a")];
    editItem.submenu = edit;
    [bar addItem:editItem];

    NSMenuItem *windowItem = [[NSMenuItem alloc] initWithTitle:@"Window" action:nil keyEquivalent:@""];
    NSMenu *window = [[NSMenu alloc] initWithTitle:@"Window"];
    [window addItem:item(@"Minimize", @selector(performMiniaturize:), @"m")];
    [window addItem:item(@"Close", @selector(performClose:), @"w")];
    [window addItem:[NSMenuItem separatorItem]];
    [window addItem:item(@"Bring All to Front", @selector(arrangeInFront:), @"")];
    windowItem.submenu = window;
    [bar addItem:windowItem];
    NSApp.windowsMenu = window;

    NSApp.mainMenu = bar;
}

static void applyStatusImage(BOOL anyOpen) {
    if (!gStatus || !gStatus.button) return;
    NSString *sym = anyOpen ? @"lock.open.fill" : @"lock.fill";
    NSImage *img = [NSImage imageWithSystemSymbolName:sym accessibilityDescription:anyOpen ? @"A vault is open" : @"Vaults locked"];
    if (img) {
        img.template = YES;
        gStatus.button.image = img;
        gStatus.button.imagePosition = NSImageLeft;
    }
}

static void rebuildMenu(NSString *json) {
    NSData *data = [json dataUsingEncoding:NSUTF8StringEncoding];
    id obj = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    NSDictionary *root = [obj isKindOfClass:[NSDictionary class]] ? obj : @{};

    BOOL menuBar = YES;
    if (root[@"menuBar"] != nil) menuBar = [root[@"menuBar"] boolValue];
    if (gStatus) gStatus.visible = menuBar;

    BOOL anyOpen = [root[@"anyOpen"] boolValue];
    applyStatusImage(anyOpen);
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

static void observeSleepAndLock(void) {
    NSNotificationCenter *ws = [[NSWorkspace sharedWorkspace] notificationCenter];
    [ws addObserver:gDelegate selector:@selector(sleepOrLock:) name:NSWorkspaceWillSleepNotification object:nil];
    [ws addObserver:gDelegate selector:@selector(sleepOrLock:) name:NSWorkspaceScreensDidSleepNotification object:nil];
    [[NSDistributedNotificationCenter defaultCenter] addObserver:gDelegate
                                                        selector:@selector(sleepOrLock:)
                                                            name:@"com.apple.screenIsLocked"
                                                          object:nil];
}

void cv_eval(const char *js) {
    NSString *s = [NSString stringWithUTF8String:js];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gMainView) {
            [gMainView evaluateJavaScript:s completionHandler:nil];
        }
        if (gBuddyView) {
            [gBuddyView evaluateJavaScript:s completionHandler:nil];
        }
    });
}

void cv_quit(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSApp terminate:nil];
    });
}

void cv_set_menu(const char *json) {
    NSString *s = [NSString stringWithUTF8String:json ? json : "{}"];
    dispatch_async(dispatch_get_main_queue(), ^{
        rebuildMenu(s);
    });
}

void cv_show_buddy(int show) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gBuddyPanel) return;
        if (show) {
            buddyKeepOnScreen();
            [gBuddyPanel orderFront:nil];
        } else {
            [gBuddyPanel orderOut:nil];
        }
    });
}

void cv_show_buddy_force(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gBuddyPanel) return;
        buddyKeepOnScreen();
        [gBuddyPanel orderFront:nil];
    });
}

void cv_open_settings(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gMainView) {
            [gMainView evaluateJavaScript:@"location.hash='#/DSettings'" completionHandler:nil];
        }
        [gMainWindow makeKeyAndOrderFront:nil];
        [NSApp activateIgnoringOtherApps:YES];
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

void cv_run(const char *uiDir) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        gCSP = [NSString stringWithUTF8String:goCSP()];
        gUIDir = [NSString stringWithUTF8String:uiDir];
        gBridge = [CVBridge new];
        gWindowMessages = [CVWindowMessages new];
        gScheme = [CVSchemeHandler new];
        gDelegate = [CVAppDelegate new];
        app.delegate = gDelegate;
        installMainMenu();
        observeSleepAndLock();

        NSRect mainFrame = NSMakeRect(0, 0, 860, 600);
        gMainView = makeView(mainFrame);
        // Like Spotify or Slack: the page's own top bar is the title bar.
        // The page runs under a transparent title bar, the system's window
        // buttons stay, and an empty unified toolbar makes the bar 52 pt
        // tall (the page's .topbar) with the buttons centered in it.
        [gMainView.configuration.userContentController addUserScript:
            [[WKUserScript alloc] initWithSource:@"document.documentElement.classList.add('mac-titlebar')"
                                   injectionTime:WKUserScriptInjectionTimeAtDocumentStart
                                forMainFrameOnly:YES]];
        gMainWindow = [[NSWindow alloc] initWithContentRect:mainFrame
                                                  styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskFullSizeContentView)
                                                    backing:NSBackingStoreBuffered
                                                      defer:NO];
        gMainWindow.title = @"Credential Vault";
        gMainWindow.titleVisibility = NSWindowTitleHidden;
        gMainWindow.titlebarAppearsTransparent = YES;
        // The native prompts find this window by its "cv.main" toolbar to
        // take its appearance (the user's theme): keep the identifier.
        NSToolbar *bar = [[NSToolbar alloc] initWithIdentifier:@"cv.main"];
        bar.showsBaselineSeparator = NO;
        gMainWindow.toolbar = bar;
        gMainWindow.toolbarStyle = NSWindowToolbarStyleUnified;
        // Until the page says which theme it shows ("theme:..."), follow
        // the Mac's appearance and use the default (dark) theme's --bg.
        applyWindowTheme(nil, YES);
        // Full screen, like Electron's hiddenInset: the toolbar comes off
        // before entering (macOS otherwise leaves a blank band over the
        // page's bar) and back on after leaving. The window buttons hide in
        // full screen, so the page's bar drops their room.
        [[NSNotificationCenter defaultCenter] addObserverForName:NSWindowWillEnterFullScreenNotification
                                                          object:gMainWindow
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(NSNotification *n) {
            gMainWindow.toolbar = nil;
            [gMainView evaluateJavaScript:@"document.documentElement.classList.add('fullscreen')" completionHandler:nil];
        }];
        [[NSNotificationCenter defaultCenter] addObserverForName:NSWindowDidExitFullScreenNotification
                                                          object:gMainWindow
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(NSNotification *n) {
            gMainWindow.toolbar = bar;
            [gMainView evaluateJavaScript:@"document.documentElement.classList.remove('fullscreen')" completionHandler:nil];
        }];
        gMainWindow.releasedWhenClosed = NO;
        gMainWindow.contentView = gMainView;
        gMainWindow.minSize = NSMakeSize(640, 420);
        [gMainWindow center];

        // The pill's own size, so restoring its place never clamps a frame
        // wider than the pill (which used to push it left on every start).
        NSRect buddyFrame = NSMakeRect(0, 0, 80, 120);
        gBuddyView = makeViewOf([CVFirstClickWebView class], buddyFrame);
        [gBuddyView setValue:@NO forKey:@"drawsBackground"];
        gBuddyPanel = [[CVBuddyPanel alloc] initWithContentRect:buddyFrame
                                                styleMask:(NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel)
                                                  backing:NSBackingStoreBuffered
                                                    defer:NO];
        gBuddyPanel.title = @"Vault buddy";
        gBuddyPanel.opaque = NO;
        gBuddyPanel.backgroundColor = [NSColor clearColor];
        gBuddyPanel.hasShadow = YES;
        gBuddyPanel.becomesKeyOnlyIfNeeded = YES;
        gBuddyPanel.collectionBehavior = NSWindowCollectionBehaviorCanJoinAllSpaces | NSWindowCollectionBehaviorFullScreenAuxiliary;
        gBuddyPanel.releasedWhenClosed = NO;
        gBuddyPanel.floatingPanel = YES;
        gBuddyPanel.level = NSFloatingWindowLevel;
        gBuddyPanel.contentView = gBuddyView;
        gBuddyPanel.hidesOnDeactivate = NO;
        buddyRestorePlace();
        // A display unplugged or a resolution change: pull it back on screen.
        [[NSNotificationCenter defaultCenter] addObserverForName:NSApplicationDidChangeScreenParametersNotification
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(NSNotification *n) { buddyKeepOnScreen(); }];

        gStatus = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
        applyStatusImage(NO);
        gStatus.button.title = @"";
        rebuildMenu(@"{\"vaults\":[],\"countLine\":\"0 open · 0 locked\",\"menuBar\":true,\"anyOpen\":false,\"soonest\":\"\"}");

        [gMainView loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:@"cv://app/"]]];
        [gBuddyView loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:@"cv://app/#/buddy"]]];

        [gMainWindow makeKeyAndOrderFront:nil];
        [app activateIgnoringOtherApps:YES];
        goUIReady();
        [app run];
    }
}
