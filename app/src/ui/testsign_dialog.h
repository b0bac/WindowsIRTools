#pragma once
#include <windows.h>

namespace wh::ui {

// Modal dialog showing the test-signing state of this machine (checked against the driver
// and certificate embedded in the program) with commands to enable or disable it.
void ShowTestSignDialog(HWND owner);

}  // namespace wh::ui
