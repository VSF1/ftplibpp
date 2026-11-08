# ftplibpp API

This guide documents the public interface declared in [`ftplib.h`](../ftplib.h). The library is a C++ FTP client based
on Thomas Pfau's ftplib. The current interface uses lowercase method names and `std::string`/`std::filesystem` values.

## Build Options

The CMake project requires `CMAKE_BUILD_TYPE`. Its options are:

The CMake option `FTPLIBPP_NOSSL` defaults to `OFF`. When enabled, it omits OpenSSL link libraries, but the current
CMake file does not define the source-level `NOSSL` macro by itself. `FTPLIBPP_BUILD_TESTS` also defaults to `OFF` and
enables the CxxTest test subdirectory when CxxTest is available.

Large-file behavior is controlled by the `NOLFS` preprocessor definition, not by a CMake option in this project.

To compile the source without TLS, the current CMake configuration needs both `-DFTPLIBPP_NOSSL=ON` and the compiler
definition `-DNOSSL` (for example via `-DCMAKE_CXX_FLAGS=-DNOSSL`). Without the compile definition, the source still
includes and calls OpenSSL even though CMake omits the OpenSSL link libraries. This is an implementation mismatch, not a
guaranteed supported build mode.

## Session Lifecycle

Create one `ftplib` object for a session, connect, log in, perform operations, then call `quit()`. The destructor calls
`quit()` before releasing the internal handle.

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

`connect()` accepts a hostname or IPv4 address, optionally followed by `:<port>`. If omitted, the system's `ftp/tcp`
service entry is used. Use a numeric port; an unrecognized service name after the colon is not safely handled by the
current implementation. The connection path uses IPv4 address structures and legacy host lookup functions.

`FTPLIB_OK` and `FTPLIB_E_NONE` are both `1`; `FTPLIB_E_ERROR` is `0`. Other negative status constants are declared in
`ftplib.h`. Most operations return an integer status, while `RawRead()` and `RawWrite()` return transfer counts on
success. `last_response()` returns a copy of the most recent control-channel response.

## Operations

The public methods are declared in `ftplib.h`. The main groups are:

| Purpose                         | Methods                                                                                                                                                                      |
|---------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Session and commands            | `connect`, `is_connected`, `login`, `quit`, `last_response`, `raw`, `site`, `systype`                                                                                        |
| Remote directories and metadata | `mkdir`, `chdir`, `cdup`, `rmdir`, `pwd`, `nlst`, `dir`, `size`, `moddate`                                                                                                   |
| File operations                 | `get`, `put`, `rename`, `del`                                                                                                                                                |
| Data connection and callbacks   | `SetConnmode`, `SetCorrectPasv`, `SetCallbackIdleFunction`, `SetCallbackLogFunction`, `SetCallbackXferFunction`, `SetCallbackArg`, `SetCallbackBytes`, `SetCallbackIdletime` |
| Direct data access              | `RawOpen`, `RawRead`, `RawWrite`, `RawClose`                                                                                                                                 |
| Server-to-server transfer       | `Fxp`                                                                                                                                                                        |
| Explicit TLS                    | `NegotiateEncryption`, `SetDataEncryption`, `SetCallbackCertFunction`                                                                                                        |

Directory listings and file transfers have overloads that use local filesystem paths, caller-provided buffers, or
strings where declared. Buffer overloads use the supplied capacity; callers should check operation status and ensure the
buffer is large enough for the expected data.

`transfermode_ascii` and `transfermode_image` select FTP ASCII and binary/image transfer modes. Transfer methods accept
an optional offset. A nonzero offset requests a resumed transfer using FTP `REST`; support depends on the server.
`connmode_pasv` is the default data connection mode; `connmode_port` selects active mode. `Fxp()` asks two FTP servers
to transfer a file directly and may be rejected by either server; encrypted data transfers are not supported by its
current implementation.

Operations return status values rather than throwing for ordinary FTP failures. The internal control-line reader throws
`std::invalid_argument` for null buffers or handles; construction can throw `std::bad_alloc`.

## TLS

TLS is optional at build time. For explicit FTPS, call `NegotiateEncryption()` after `connect()` and before `login()`.
After negotiation, `SetDataEncryption(ftplib::dataencryption_secure)` requests protected data connections;
`dataencryption_unencrypted` requests clear data connections. The latter still leaves the control channel protected.

The library initializes OpenSSL with peer verification disabled. A caller can install a certificate callback with
`SetCallbackCertFunction()` and reject certificates there. Without application-level certificate validation, TLS
encrypts traffic but does not authenticate the server. The camera-controller server's current FTP adapter does not call
the TLS methods and therefore uses ordinary FTP.

## Callbacks and Diagnostics

Callbacks are function pointers. `SetCallbackArg()` supplies the shared opaque argument passed to callbacks.

- The idle callback runs while waiting for socket activity; returning `FTPLIB_E_NONE` continues waiting.
- The transfer callback is enabled with `SetCallbackXferFunction()` and a positive `SetCallbackBytes()` threshold. A
  callback return value of zero stops the transfer.
- The log callback receives control-channel text and a flag indicating outgoing (`false`) or incoming (`true`) data.
- The certificate callback is available only in SSL-enabled builds.

`SetCallbackIdletime()` sets the socket wait interval in milliseconds. Consult the method declarations in `ftplib.h` for
exact callback signatures and argument types.

## Known Implementation Caveats

- The source currently dereferences the service lookup result for an unrecognized named port service. Prefer numeric
  ports and avoid unsupported service names.
- A short write during a file upload stops the data loop, but the transfer helper can return the result of closing the
  FTP data connection rather than reporting the incomplete write. Do not treat a successful status alone as proof that
  the remote file contains all expected bytes.
- The CxxTest suite contains tests that connect to a public FTP server. Those tests require network access and should
  not be considered offline unit tests.

## Declaration-by-Declaration Reference

The following names and signatures match `ftplib.h`. The header remains authoritative if this document and source
differ.

### Public enums

| Enum value                         | Value / behavior                                                           |
|------------------------------------|----------------------------------------------------------------------------|
| `accesstype_dir`                   | Open an `NLST` directory listing.                                          |
| `accesstype_dirverbose`            | Open a `LIST -aL` listing.                                                 |
| `accesstype_fileread`              | Read a remote file with `RETR`.                                            |
| `accesstype_filewrite`             | Write a remote file with `STOR`.                                           |
| `accesstype_filereadappend`        | Read from an offset, appending locally or advancing a caller buffer.       |
| `accesstype_filewriteappend`       | Write from an offset using `REST`.                                         |
| `transfermode_ascii` (`'A'`)       | Text mode; helper code performs line-ending conversion.                    |
| `transfermode_image` (`'I'`)       | Binary/image mode; helper code transfers byte chunks.                      |
| `connmode_pasv` (`1`)              | Passive data connection; default.                                          |
| `connmode_port`                    | Active data connection using `PORT`.                                       |
| `fxpmethod_defaultfxp` (`0`)       | `PASV` on destination, `PORT` on source.                                   |
| `fxpmethod_alternativefxp`         | `PASV` on source, `PORT` on destination.                                   |
| `dataencryption_unencrypted` (`0`) | Clear data connection (`PROT C`) with the TLS control connection retained. |
| `dataencryption_secure`            | Protected data connection (`PROT P`).                                      |

### Status constants

| Constant                        | Numeric value | Meaning in this implementation                                         |
|---------------------------------|--------------:|------------------------------------------------------------------------|
| `FTPLIB_OK` / `FTPLIB_E_NONE`   |           `1` | Success for most command helpers.                                      |
| `FTPLIB_E_ERROR`                |           `0` | General failure; zero also denotes EOF or a stop in some data helpers. |
| `FTPLIB_E_INVALID_IO_OPERATION` |          `-1` | Invalid direction or I/O failure in selected internal operations.      |
| `FTPLIB_E_SSL_NOT_SUPPORTED`    |        `-100` | SSL operation requested from a `NOSSL` build.                          |
| `FTPLIB_E_NO_ANSWER`            |        `-200` | `quit()` found no active control socket.                               |
| `FTPLIB_E_READ_FAILURE`         |        `-201` | Declared, but not used as a consistent result for read failures.       |

Do not treat all methods as returning a boolean. Most command methods use `1`/`0`, `quit()` can return `-200`,
`RawRead()` and `RawWrite()` report byte counts, and `Fxp()` has its own mixed return convention.

### Session API

| Declaration                                                   | Details                                                                                                                                                                                                                                      |
|---------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `ftplib()`                                                    | Allocates and initializes the internal handle, response buffer, and (when enabled) SSL objects. Allocation can throw `std::bad_alloc`.                                                                                                       |
| `virtual ~ftplib()`                                           | Calls `quit()`, then frees SSL and allocated handle resources. Use explicit `quit()` if its return status matters.                                                                                                                           |
| `int connect(const std::string &host)`                        | Connects to an IPv4 FTP endpoint and reads the initial greeting. Accepts `hostname`, `IPv4`, or `host:numeric-port`; omitted port uses the system `ftp/tcp` service. Unknown named service strings are unsafe in the current implementation. |
| `bool is_connected() const noexcept`                          | Tests whether the stored socket value is nonzero; it does not check remote liveness.                                                                                                                                                         |
| `int login(const std::string &user, const std::string &pass)` | Sends `USER`; sends `PASS` only after a 3xx reply. A 2xx `USER` reply is accepted as complete login.                                                                                                                                         |
| `int quit()`                                                  | Sends `QUIT`, expects 2xx, closes the control socket. With no socket returns `FTPLIB_E_NO_ANSWER`; a second call after successful close is not success.                                                                                      |
| `const std::string last_response() noexcept`                  | Returns a copy of the last response when the handle is in control mode, otherwise an empty string. The response can be a server reply or a locally generated message.                                                                        |

### Command and metadata API

| Declaration | Command and behavior |
| --- | --- |
| `int site(const std::string &cmd)` | Sends `SITE <cmd>`; expects 2xx. |
| `int raw(const std::string &cmd)` | Sends exactly the supplied command text plus CRLF; expects 2xx. It does not expose a caller-selected expected reply class. |
| `int systype(std::string *buf)` | Sends `SYST` and parses a system token into `buf`. The pointer is not null-checked; parsing depends on the reply format. |
| `int mkdir(const std::string &path)` | Sends `MKD <path>`; rejects an empty path locally. |
| `int chdir(const std::string &path)` | Sends `CWD <path>`. |
| `int cdup()` | Sends `CDUP`. |
| `int rmdir(const std::string &path)` | Sends `RMD <path>`. |
| `int pwd(std::string *path)` | Sends `PWD`, extracts a quoted path; null output or missing quote returns failure. |
| `int size(const std::string &path, int *size, transfermode mode)` | Sends `TYPE` and `SIZE`, parses an integer into `size`. The output pointer is not null-checked and the value type limits representable sizes. |
| `int moddate(const std::string &path, std::string *dt)` | Sends `MDTM`; writes the response suffix beginning at byte 4. Rejects empty path or null output. |
| `int rename(const std::string &src, const std::string &dst)` | Sends `RNFR` expecting 3xx, then `RNTO` expecting 2xx. |
| `int del(const std::string &src)` | Sends `DELE <src>`. |

Path and command strings are concatenated into FTP control commands. These methods do not provide a general escaping or
validation layer; callers must supply syntactically valid, trusted values.

### Directory listing API

| Declaration                                                                  | Details                                                                              |
|------------------------------------------------------------------------------|--------------------------------------------------------------------------------------|
| `int nlst(const std::filesystem::path &outputfile, const std::string &path)` | ASCII `NLST` listing written to a local file.                                        |
| `int nlst(void *buffer, std::size_t size, const std::string &path)`          | ASCII `NLST` listing into a fixed-capacity caller buffer.                            |
| `int nlst(std::string *str, const std::string &path)`                        | ASCII `NLST` listing appended to a string after clearing it. `str` must be non-null. |
| `int dir(const std::filesystem::path &outputfile, const std::string &path)`  | ASCII `LIST -aL` listing written to a local file.                                    |
| `int dir(void *buffer, std::size_t size, const std::string &path)`           | ASCII `LIST -aL` listing into a fixed-capacity caller buffer.                        |

For `nlst()` and `dir()`, an empty remote path omits the command's path argument. The buffer overloads do not return a
byte count or grow the buffer. Listing format is controlled by the remote server.

### File-transfer API

| Declaration                                                                                                        | Details                                                                                                                                                               |
|--------------------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `int get(const std::filesystem::path &outputfile, const std::string &path, transfermode mode, off64_t offset = 0)` | Downloads to a local file. Offset zero opens/truncates the output; nonzero asks the server for `REST` and appends locally.                                            |
| `int get(void *buffer, std::size_t size, const std::string &path, transfermode mode, off64_t offset = 0)`          | Downloads into fixed memory. For nonzero offset, `size` is treated as total capacity and the buffer pointer advances by the offset. No transferred count is returned. |
| `int put(const std::filesystem::path &inputfile, const std::string &path, transfermode mode, off64_t offset = 0)`  | Uploads a local file. Nonzero offset sends `REST` and seeks the local input to that offset.                                                                           |
| `int put(void *buffer, std::size_t size, const std::string &path, transfermode mode, off64_t offset = 0)`          | Uploads fixed memory. Nonzero offset advances the input pointer and sends `REST` for the remote side.                                                                 |

`mode` must be `transfermode_ascii` or `transfermode_image`. Restart support depends on the server. Buffer callers
provide valid memory for the full capacity; the library does not return the final byte count. The current high-level
helpers have known short-I/O reporting gaps; see [Known implementation caveats](#known-implementation-caveats).

An empty local path selects standard input for uploads and standard output for downloads and listings. This behavior
comes from the shared file-transfer helper; it is not a separate public overload.

### Callback API

| Typedef and setter                                                                                                       | Details                                                                                                                                    |
|--------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------|
| `FtpCallbackIdle = int (*)(void *arg)`; `void SetCallbackIdleFunction(FtpCallbackIdle pointer)`                          | Configures the callback used during readiness waits. Returning `FTPLIB_E_NONE` continues waiting; another value exits the wait.            |
| `FtpCallbackLog = void (*)(const char *str, void *arg, bool out)`; `void SetCallbackLogFunction(FtpCallbackLog pointer)` | Receives control text. `out == false` means outgoing and `out == true` incoming. Outgoing `PASS` may contain credentials.                  |
| `FtpCallbackXfer = int (*)(off64_t xfered, void *arg)`; `void SetCallbackXferFunction(FtpCallbackXfer pointer)`          | Receives cumulative transfer bytes when enabled by a nonzero threshold. Returning zero stops the helper.                                   |
| `void SetCallbackArg(void *arg)`                                                                                         | Sets the single opaque pointer passed to all configured callbacks. Keep the pointed-to object alive while callbacks may run.               |
| `void SetCallbackBytes(off64_t bytes)`                                                                                   | Sets the transfer threshold; callback fires when the interval counter is strictly greater than this value. Zero disables it.               |
| `void SetCallbackIdletime(int time)`                                                                                     | Sets `select()` timeout in milliseconds. Zero means immediate poll; data handles only copy the idle callback when this timeout is nonzero. |

Callbacks execute synchronously within the calling operation. Callback functions should avoid blocking and re-entering
the same `ftplib` object.

### Data-connection API

| Declaration                       | Details                                                                              |
|-----------------------------------|--------------------------------------------------------------------------------------|
| `void SetConnmode(connmode mode)` | Selects passive (default) or active data setup; setter does not validate the enum.   |
| `void SetCorrectPasv()`           | Replaces the IPv4 PASV response address with the peer address of the control socket. |
| `void UnsetCorrectPasv()`         | Disables that PASV address correction.                                               |

The implementation uses classic `PASV` and `PORT`; EPSV/EPRT and IPv6 data connections are not present.

### Raw data API

| Declaration                                                                                  | Details                                                                                          |
|----------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------|
| `ftphandle_t RawOpen(const std::filesystem::path &path, accesstype type, transfermode mode)` | Creates a raw data operation and returns its handle; returns null on setup failure.              |
| `int RawRead(void *buf, int max, ftphandle_t handle)`                                        | Reads up to `max` bytes. Returns a count; zero may mean EOF, error, or callback stop.            |
| `int RawWrite(const void *buf, int len, ftphandle_t handle)`                                 | Writes up to `len` bytes and returns the reported count; callers must handle partial writes.     |
| `int RawClose(ftphandle_t handle)`                                                           | Closes and frees the data handle; reads final transfer response when linked to a control handle. |

Always close successful raw handles. `ftphandle` is declared publicly, but its fields are implementation-owned and not a
stable API for mutation.

### TLS API

| Declaration                                             | Details                                                                                                                    |
|---------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------|
| `int NegotiateEncryption()`                             | Sends `AUTH TLS` and performs an OpenSSL handshake on the control connection. Call after `connect()` and before `login()`. |
| `int SetDataEncryption(dataencryption enc)`             | Sends `PBSZ 0`, then `PROT P` or `PROT C`; requires TLS control negotiation.                                               |
| `void SetCallbackCertFunction(FtpCallbackCert pointer)` | Registers a post-handshake peer-certificate callback. `false` rejects the session. No verification occurs by default.      |

With `NOSSL`, `NegotiateEncryption()` and `SetDataEncryption()` return `FTPLIB_E_SSL_NOT_SUPPORTED`; the certificate
setter is a no-op.

### FXP API

`static int Fxp(ftplib *src, ftplib *dst, const std::string &pathSrc, const std::string &pathDst, transfermode mode,
fxpmethod method)` performs a server-to-server transfer between two already connected and authenticated sessions. The
default method asks `dst` for `PASV` and sends `PORT` to `src`; the alternative reverses the roles. It returns `-1` for
selected setup failures, `0` for transfer failure, and a truthy response-derived result on success. Server policy and
network topology may reject FXP. Null session pointers are not checked, and TLS data channels are not implemented for
FXP.
