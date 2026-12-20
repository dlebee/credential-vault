#ifndef CV_WEBVIEW_DARWIN_H
#define CV_WEBVIEW_DARWIN_H

// Starts AppKit and never returns. uiDir is the absolute bundled UI path.
void cv_run(const char *uiDir);
void cv_eval(const char *js);
void cv_quit(void);
void cv_set_menu(const char *json);
void cv_show_buddy(int show);
void cv_show_buddy_force(void);
void cv_open_settings(void);
void cv_set_menubar(int show);
int cv_set_login_item(int on, char **errOut);

#endif
