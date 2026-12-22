#ifndef CV_WEBVIEW_FAKES_H
#define CV_WEBVIEW_FAKES_H

// Test builds only. No window here is ever put on the screen.

// The delegates a test web view gets.
enum {
	cvDelegateWails,       // Wails' own class, for both
	cvDelegateOtherNav,    // another class decides on navigation
	cvDelegateOtherUI,     // another class decides on new windows
	cvDelegateNoNav,       // nobody decides on navigation
	cvDelegateNoUI,        // nobody decides on new windows
	cvDelegateLongerNav,   // Wails' class, plus the form WebKit prefers to ours
};

// Runs the main thread's events for a moment.
void cv_test_pump(void);
// Whether the startup check accepts a web view with these delegates.
int cv_test_accepts(int delegates);
// What cv_adopt says when the main window (or else the buddy) has them.
const char *cv_test_adopt(int delegates, int inMain);
// Loads our page in a web view, then sends it to url, by script or directly.
// Returns the address it ends on (free it), or NULL when our page never loaded.
char *cv_test_navigate(int delegates, const char *url, int byScript);

#endif
