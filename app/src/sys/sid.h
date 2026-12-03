#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "base/error.h"

namespace wh::sys {

// SidToString / AccountFromSid return an empty string on failure; account lookups are cached.
std::wstring SidToString(const void* sid);
std::wstring AccountFromSid(const void* sid);
std::wstring AccountFromSidString(const std::wstring& sidString);

}  // namespace wh::sys
