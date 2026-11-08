# ftplibpp

ftplibpp is a C++ FTP client library. Each `ftplib` object owns one control session and creates data connections for
listings and transfers. The implementation supports passive and active data modes, restart offsets, callbacks, optional
explicit FTPS, and server-to-server transfers (FXP). The current public interface is declared in [`ftplib.h`](ftplib.h).

This documentation is based on the source in this directory (CMake project version 2.0.5). It is source-derived and does
not guarantee interoperability with every FTP server.

## Build

Use CMake 3.10 or newer and a compiler with C++17 `<filesystem>` support. The CMake project requires an explicit build
type. OpenSSL support is enabled by default where supported. The `FTPLIBPP_NOSSL` option omits OpenSSL link libraries,
but the current CMake file does not propagate the source-level `NOSSL` definition. To compile without TLS, pass both the
option and the macro through `CMAKE_CXX_FLAGS` as shown below. Run from this directory:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

To build without TLS support:

```sh
cmake -S . -B build-nossl -DCMAKE_BUILD_TYPE=Release -DFTPLIBPP_NOSSL=ON -DCMAKE_CXX_FLAGS=-DNOSSL
cmake --build build-nossl --parallel
```

The CMake targets are `libftp++` (shared) and `libftp++-static` (static). The install rules install the shared library
and header only for Release builds. Large-file compatibility is controlled by the `NOLFS` preprocessor definition, not a
CMake option.

## Tests

Tests are disabled by default. Configure with `-DFTPLIBPP_BUILD_TESTS=ON`; CxxTest must be discoverable for test targets
to be generated. Then build and run CTest:

```sh
cmake -S . -B build-tests -DCMAKE_BUILD_TYPE=Debug -DFTPLIBPP_BUILD_TESTS=ON
cmake --build build-tests --parallel
ctest --test-dir build-tests --output-on-failure
```

Current tests include cases that contact a public FTP server. They require external network access and a live remote
service; they are not offline unit tests.

## Quick Start

Call `connect()`, optionally negotiate TLS, call `login()`, perform operations, then call `quit()`:

```cpp
#include <ftplib.h>

int upload_capture() {
    ftplib ftp;
    if (ftp.connect("ftp.example.net:21") != FTPLIB_OK) {
        return 1;
    }
    if (ftp.login("user", "password") != FTPLIB_OK) {
        ftp.quit();
        return 1;
    }

    const int result = ftp.put("capture.jpg", "/incoming/capture.jpg", ftplib::transfermode_image);
    ftp.quit();
    return result == FTPLIB_OK ? 0 : 1;
}
```

This example has not been run against an FTP server. Replace the sample host, credentials, and paths with values for a
server you control. The log callback can receive the outgoing `PASS` command; redact credentials before logging.

## Documentation

- [Complete public API reference](docs/API.md)
- [Implementation and data-flow guide](docs/implementation.md)

## Security and Compatibility

FTP is unencrypted by default. Explicit FTPS is optional, and the current OpenSSL setup does not verify peer certificates
unless the application supplies a certificate callback. Register a callback that validates the server certificate before
treating the TLS session as authenticated. The connection implementation uses IPv4 socket structures and legacy hostname
lookup; IPv6 support is not established by this source. See [API caveats](docs/API.md#known-implementation-caveats) and
[implementation limitations](docs/implementation.md#security-and-limitations).
