#ifndef CV_WEBVIEW_DARWIN_H
#define CV_WEBVIEW_DARWIN_H

// Adds our rules to every web view Wails makes. Call before Wails makes a
// window. Returns NULL, or why the rules could not be added.
const char *cv_install_guards(void);
// Finishes the two Wails windows (NSWindow, NSPanel) and adds the menu bar
// item. Main thread, in the same turn the windows are made. Returns NULL, or
// what is wrong with them.
const char *cv_adopt(void *mainWindow, void *buddyPanel);

void cv_main_theme(int followMac, int dark);
void cv_main_close(void);
void cv_main_loaded(void);
void cv_buddy_keep_on_screen(void);
void cv_buddy_move(double dx, double dy);
void cv_buddy_size(double w, double h);
void cv_buddy_bubble(double w, double h, double pillW);

void cv_set_menu(const char *json);
void cv_set_menubar(int show);
int cv_set_login_item(int on, char **errOut);

#endif
