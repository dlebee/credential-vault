//go:build fakes && darwin && cgo

// Web views for the tests of the web view rules: test builds only.

#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>
#import <objc/runtime.h>
#include <string.h>
#include "webview_darwin.h"
#include "webview_fakes.h"

WKWebView *cvViewOf(NSWindow *w); // webview_darwin.m

// Allows everything, as a delegate that is not ours might.
@interface CVTestOther : NSObject <WKNavigationDelegate, WKUIDelegate>
@end
@implementation CVTestOther
- (void)webView:(WKWebView *)v decidePolicyForNavigationAction:(WKNavigationAction *)a
    decisionHandler:(void (^)(WKNavigationActionPolicy))decide {
    decide(WKNavigationActionPolicyAllow);
}
- (WKWebView *)webView:(WKWebView *)v createWebViewWithConfiguration:(WKWebViewConfiguration *)c
    forNavigationAction:(WKNavigationAction *)a windowFeatures:(WKWindowFeatures *)f {
    return nil;
}
@end

// Serves an empty page for our own scheme.
@interface CVTestPage : NSObject <WKURLSchemeHandler>
@end
@implementation CVTestPage
- (void)webView:(WKWebView *)v startURLSchemeTask:(id<WKURLSchemeTask>)t {
    NSData *d = [@"<title>ours</title>" dataUsingEncoding:NSUTF8StringEncoding];
    [t didReceiveResponse:[[NSURLResponse alloc] initWithURL:t.request.URL MIMEType:@"text/html"
                                       expectedContentLength:(NSInteger)d.length textEncodingName:@"utf-8"]];
    [t didReceiveData:d];
    [t didFinish];
}
- (void)webView:(WKWebView *)v stopURLSchemeTask:(id<WKURLSchemeTask>)t {}
@end

// Stand in for Wails' windows: they have its webView property.
@interface CVTestWindow : NSWindow
@property (strong) WKWebView *webView;
@end
@implementation CVTestWindow
@end
@interface CVTestPanel : NSPanel
@property (strong) WKWebView *webView;
@end
@implementation CVTestPanel
@end

static void ignore(id self, SEL _cmd, id a, id b) {}
static void longerNav(id self, SEL _cmd, id v, id a, id p, void (^decide)(WKNavigationActionPolicy, id)) {
    decide(WKNavigationActionPolicyAllow, p);
}

// Wails' delegate class without its event reports, which need a running
// app. The rules it inherits are the ones cv_install_guards added.
static Class wailsClass(BOOL longer) {
    static Class made[2];
    if (made[longer]) return made[longer];
    Class c = objc_allocateClassPair(objc_getClass("WebviewWindowDelegate"),
                                     longer ? "CVTestWailsLonger" : "CVTestWails", 0);
    class_addMethod(c, @selector(webView:didStartProvisionalNavigation:), (IMP)ignore, "v@:@@");
    class_addMethod(c, @selector(webView:didCommitNavigation:), (IMP)ignore, "v@:@@");
    class_addMethod(c, @selector(webView:didFinishNavigation:), (IMP)ignore, "v@:@@");
    if (longer) {
        class_addMethod(c, @selector(webView:decidePolicyForNavigationAction:preferences:decisionHandler:),
                        (IMP)longerNav, "v@:@@@@?");
    }
    objc_registerClassPair(c);
    return made[longer] = c;
}

// The web view keeps its delegates weakly: keep holds them.
static WKWebView *makeView(int delegates, NSMutableArray *keep) {
    WKWebViewConfiguration *cfg = [WKWebViewConfiguration new];
    [cfg setURLSchemeHandler:[CVTestPage new] forURLScheme:@"wails"];
    WKWebView *v = [[WKWebView alloc] initWithFrame:NSMakeRect(0, 0, 200, 200) configuration:cfg];
    id wails = [wailsClass(delegates == cvDelegateLongerNav) new];
    id other = [CVTestOther new];
    [keep addObject:wails];
    [keep addObject:other];
    v.navigationDelegate = delegates == cvDelegateNoNav ? nil : delegates == cvDelegateOtherNav ? other : wails;
    v.UIDelegate = delegates == cvDelegateNoUI ? nil : delegates == cvDelegateOtherUI ? other : wails;
    return v;
}

static id makeWindow(Class cls, int delegates, NSMutableArray *keep) {
    NSWindow *w = [[cls alloc] initWithContentRect:NSMakeRect(0, 0, 200, 200)
                                         styleMask:NSWindowStyleMaskBorderless
                                           backing:NSBackingStoreBuffered
                                             defer:YES];
    w.releasedWhenClosed = NO;
    WKWebView *v = makeView(delegates, keep);
    [w.contentView addSubview:v];
    [w setValue:v forKey:@"webView"];
    return w;
}

static void onMain(void (^f)(void)) { dispatch_sync(dispatch_get_main_queue(), f); }

void cv_test_pump(void) {
    [[NSRunLoop mainRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.02]];
}

int cv_test_accepts(int delegates) {
    __block int ok = 0;
    onMain(^{
        NSMutableArray *keep = [NSMutableArray new];
        ok = cvViewOf(makeWindow([CVTestWindow class], delegates, keep)) != nil;
    });
    return ok;
}

const char *cv_test_adopt(int delegates, int inMain) {
    __block const char *msg = NULL;
    onMain(^{
        NSMutableArray *keep = [NSMutableArray new];
        // cv_adopt keeps the windows it is given, refused or not.
        static NSMutableArray *held;
        if (!held) held = [NSMutableArray new];
        id w = makeWindow([CVTestWindow class], inMain ? delegates : cvDelegateWails, keep);
        id b = makeWindow([CVTestPanel class], inMain ? cvDelegateWails : delegates, keep);
        [held addObject:@[w, b, keep]];
        msg = cv_adopt((__bridge void *)w, (__bridge void *)b);
    });
    return msg;
}

// settled waits until v has stopped loading for a moment, at most 10 s.
static BOOL settled(WKWebView *v) {
    int quiet = 0;
    for (int i = 0; i < 500 && quiet < 15; i++) {
        usleep(20000);
        __block BOOL busy = NO;
        onMain(^{ busy = v.loading; });
        quiet = busy ? 0 : quiet + 1;
    }
    return quiet >= 15;
}

char *cv_test_navigate(int delegates, const char *url, int byScript) {
    NSMutableArray *keep = [NSMutableArray new];
    NSString *to = [NSString stringWithUTF8String:url];
    __block WKWebView *v = nil;
    __block NSString *at = nil;
    onMain(^{
        v = makeView(delegates, keep);
        [v loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:@"wails://localhost/"]]];
    });
    char *out = NULL;
    if (settled(v)) {
        onMain(^{ at = v.title; });
        if ([at isEqualToString:@"ours"]) {
            onMain(^{
                if (byScript) {
                    [v evaluateJavaScript:[NSString stringWithFormat:@"location.href='%@'", to] completionHandler:nil];
                } else {
                    [v loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:to]]];
                }
            });
            if (settled(v)) {
                onMain(^{ at = v.URL.absoluteString; });
                out = strdup(at.UTF8String ?: "");
            }
        }
    }
    onMain(^{ v = nil; }); // web views end on the main thread
    return out;
}
