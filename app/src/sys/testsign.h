#pragma once
#include <cstdint>
#include <string>

#include "base/error.h"

namespace wh::sys {

// Test-signing state of this machine, checked against the certificate and the kernel
// driver that are embedded in this program.
struct TestSignState {
    bool elevated = false;
    bool secureBootCapable = false;
    bool secureBootOn = false;          // test signing cannot be enabled while it is
    int testSigning = -1;               // code-integrity option: 1 on, 0 off, -1 unknown
    bool embeddedCertPresent = false;   // IDR_WH_TESTCERT
    std::wstring certSubject;
    std::wstring certThumbprint;        // SHA-1, colon separated
    uint64_t certNotAfter = 0;          // FILETIME
    bool embeddedDriverPresent = false;
    bool embeddedDriverSigned = false;  // the embedded .sys carries a signature
    std::wstring driverSigner;          // subject of that signature
    bool driverSignedByEmbeddedCert = false;
    bool certInRoot = false;            // LocalMachine\Root holds the certificate
    bool certInTrustedPublisher = false;
};

TestSignState QueryTestSignState();
// One line per fact, for the dialog and the command line.
std::wstring DescribeTestSignState(const TestSignState& state);

// Imports the embedded certificate into LocalMachine\Root and \TrustedPublisher and runs
// "bcdedit /set testsigning on". Needs elevation and takes effect after a reboot. Every
// step is appended to 'log'.
//
// With BitLocker protecting the system drive, the reboot asks for its recovery key. That
// state is not read here (the BitLocker WMI namespace answered nothing useful where it was
// tried): the dialog and the README tell the user instead.
Status EnableTestSigning(const TestSignState& state, std::wstring& log);
// Runs "bcdedit /set testsigning on" or "off"; 'output' receives the tool's text.
Status RunBcdEditTestSigning(bool enable, std::wstring& output);
// Removes the embedded certificate from both stores (all copies with its hash).
Status RemoveTestCertificate(std::wstring& log);

// Formats "bcdedit" style console text (OEM code page) for display.
std::wstring ConsoleTextToWide(const std::string& raw);

}  // namespace wh::sys
