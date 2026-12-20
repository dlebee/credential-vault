#ifndef CV_LOGINBOX_WINDOW_H
#define CV_LOGINBOX_WINDOW_H

#include <stdint.h>

// The main screen's backing scale (2 on Retina).
double cvbox_backing_scale(void);
// Shows machine (a VZVirtualMachine) in a new window. Returns 0, or -1 if
// machine is not a VZVirtualMachine. goLoginBoxWindowClosed(handle) is
// called when the person closes the window.
int cvbox_window_open(void *machine, double width, double height, const char *title, uintptr_t handle);
// Closes the window for handle, if it is still open. Does not call back.
void cvbox_window_close(uintptr_t handle);

#endif
