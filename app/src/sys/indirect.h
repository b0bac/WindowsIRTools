#pragma once
#include <string>

namespace wh::sys {

// Resolves "@file,-id" (resource string) and "@inf,%key%;default" (INF string) references
// to the localized text they denote, as used by service display names and Winsock catalogs.
// Anything else is returned unchanged. Results are cached; the function is thread-safe.
std::wstring ResolveIndirectString(const std::wstring& raw);

// Expands %variables% (kept here so callers need no shell namespace).
std::wstring ExpandEnvironment(const std::wstring& text);

}  // namespace wh::sys
