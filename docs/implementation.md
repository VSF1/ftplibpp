# Implementation Guide

This document walks through the current `ftplib.cpp` and `ftplib.h` implementation. It records observable behavior and
the design choices encoded in the source; it is not a claim of full FTP/FTPS conformance. The CMake project declares
version 2.0.5.

## Scope and Structure

`ftplib.h` declares the `ftplib` session class, callback types, status constants, enums, and the `ftphandle` structure.
`ftplib.cpp` implements the protocol, socket handling, transfer helpers, and optional OpenSSL integration. The CMake
project compiles this source into shared and static libraries. A session is represented by one `ftplib` object; its
control handle holds the FTP control socket and session state. Each listing or transfer opens a separate data socket and
temporary data handle.

The public `ftphandle` type exists to support `RawOpen()` and related methods. Its member layout is not a stable contract;
callers should not mutate or free it directly. The library stores mutable response, callback, offset, connection-mode,
and TLS state on the session object. The source has no synchronization, so concurrent calls on one object are not
supported by a documented guarantee.

## Build Decisions

The standalone CMake project requires `CMAKE_BUILD_TYPE`, sets version `2.0.5` and ABI `SOVERSION 2`, and builds
`libftp++` (shared) and `libftp++-static` (static). The CMake option `FTPLIBPP_NOSSL` defaults off; `FTPLIBPP_BUILD_TESTS`
defaults off. Release builds install the shared target and header. The source uses `std::filesystem`, so the compiler
must provide C++17 filesystem support even though the standalone CMake file does not set `CXX_STANDARD` itself.

On UNIX/Apple builds, the CMake file links OpenSSL unless `FTPLIBPP_NOSSL` is enabled. However, the enabled branch only
omits link libraries; it does not add the source-level `NOSSL` definition. A no-TLS build therefore needs both
`-DFTPLIBPP_NOSSL=ON` and a compiler definition such as `-DCMAKE_CXX_FLAGS=-DNOSSL`. The non-UNIX branch adds `NOSSL`.
The source/header `NOLFS` definition substitutes legacy types and file functions; it is not exposed as a CMake option.
These flags are separate mechanisms and should be checked against the actual toolchain.

## Session Initialization and Shutdown

1. `ftplib()` allocates a zeroed `ftphandle` and a fixed-size control buffer, then initializes defaults such as passive
   mode and null callbacks.
2. With SSL enabled, the constructor initializes OpenSSL and creates an SSL context/session. The context disables
   certificate verification.
3. `connect()` sets control state, resolves an IPv4 host/port, creates a TCP socket, enables `SO_REUSEADDR`, connects,
   and reads the greeting.
4. `login()` sends `USER`. It sends `PASS` only if the server responds with a 3xx continuation; a 2xx `USER` response is
   accepted as an already-complete login.
5. Operations issue commands through the control handle. Data operations allocate and close temporary data handles.
6. `quit()` sends `QUIT` when a socket is active and closes the socket. The destructor also calls `quit()`, frees SSL
   objects, and releases allocated buffers and the handle.

Call `quit()` explicitly if the caller needs to observe its result. Calling it after the socket has already been closed
returns `FTPLIB_E_NO_ANSWER`; the destructor cannot communicate that result.

## Address Resolution and Control Protocol

`connect()` splits the host string at its first colon. Numeric port text is converted directly; with no colon, the
implementation looks up the `ftp/tcp` service. It uses `sockaddr_in` plus `inet_aton`/`gethostbyname` on POSIX or
`inet_addr` on Windows. The source therefore implements IPv4 address handling, not IPv6.

After connecting, the client expects a 2xx greeting. FTP commands are sent as text plus CRLF. Most methods expect 2xx;
login's `USER` expects 3xx before `PASS`, rename expects 3xx for `RNFR`, and data setup expects preliminary 1xx before
reading the final response.

`read_line()` keeps a fixed buffer for unread data, finds LF, converts CRLF to LF for its returned string, and retains
remaining bytes for later reads. `read_resp()` detects multiline responses by the FTP `xyz-` prefix and reads until
the matching space-terminated response line. It compares the first response digit with the expected class passed by the caller. `raw()`
still expects 2xx; there is no public method to select another response class.

The connection string accepts a numeric port suffix, e.g. `host:21`. If a nonnumeric service name is used, the code
calls `getservbyname()` and dereferences the result without checking for null. A numeric port avoids that specific
failure. The client also has no general connect/command timeout; the idle callback controls waits only when configured.

## Data-Connection Setup

`FtpAccess()` sends `TYPE A` or `TYPE I`, maps the requested access type to a listing or file command, then uses the
configured data-connection mode. The modes and command sequence are implementation choices; firewalls, NAT, and server
policy affect whether they work.

### Passive mode

Passive mode is the default. The client sends `PASV`, parses six comma-separated octets from the response, constructs an
IPv4 endpoint, sends `REST <offset>` when a nonzero offset is active, sends the requested command (`NLST`, `LIST -aL`,
`RETR`, or `STOR`), connects the data socket, and reads a preliminary 1xx response.

`SetCorrectPasv()` replaces the address from the PASV reply with the address of the control connection's peer. It is
intended for servers that advertise a private address behind NAT; it does not alter the advertised data port. The parser
expects the traditional PASV response format, not EPSV.

### Active mode

Active mode creates a local listening socket using the local IPv4 address of the control connection and an ephemeral
port. The client sends `PORT`, sends `REST` if needed, issues the data command, and accepts the server's connection. The
accept wait is limited to 30 seconds. The server must be able to connect back to the client, which is often incompatible
with inbound firewalls or NAT.

This code uses `PORT`, not EPRT, and has no IPv6 active-mode path.

## Transfer Decisions

There are three internal `FtpXfer()` paths, selected by the public overload:

- **Local file:** opens a local `FILE*`, uses chunks up to `FTPLIB_BUFSIZ`, and closes the file and data handle. Image
  mode uses binary file mode. A download with nonzero offset uses local append mode; an upload seeks its local source to
  the requested offset.
- **Caller buffer:** transfers up to the supplied capacity in chunks. For nonzero offset the implementation advances
  the buffer pointer by the offset and also sends `REST` to the server. The API returns status but no byte count.
- **String:** used only by the public `nlst(std::string*, ...)` overload. It clears the output for ordinary listing
  operations and appends each returned string chunk.

ASCII mode uses line helpers that insert CR before bare LF on writes and normalize CRLF on reads. Image mode uses byte
I/O. `nlst()` sends `NLST`; `dir()` sends the literal `LIST -aL`. The listing syntax and returned text are server-defined.

After the data loop, `FtpClose()` shuts down and closes the data socket, frees its handle, and reads the final 2xx control
response for handles linked to the session. `get()` and `put()` do not expose a byte count. Buffer overloads do not grow
memory or report how much output was stored.

Offsets rely on server `REST` support. The local-file and buffer helpers coordinate the local offset with that remote
restart request, but the library does not verify that the server resumed at the requested byte.

## TLS and Data Protection

TLS is optional at build time. `NegotiateEncryption()` sends `AUTH TLS`, attaches an OpenSSL BIO to the control socket,
and starts the TLS handshake. It should be called after `connect()` and before `login()`. This is explicit FTPS; implicit
FTPS is not implemented.

`SSL_CTX_set_verify()` is configured with `SSL_VERIFY_NONE`. If the caller registered a certificate callback, the code
obtains the peer certificate after the handshake and invokes the callback; a `false` result causes negotiation failure.
Without a callback, the library encrypts but does not authenticate the server. The callback is not wired as OpenSSL's
certificate-verification callback.

`SetDataEncryption()` sends `PBSZ 0`, then `PROT P` for protected data or `PROT C` for clear data. It requires a
negotiated control TLS session. Clear data mode does not turn off control-channel TLS. The FXP implementation does not
establish TLS data channels.

## Callback Execution

The session stores callback function pointers and one opaque argument. Data handles copy callback state during setup.
Callbacks run synchronously inside socket or transfer helpers:

- The idle callback is used by `socket_wait()`. A return of `FTPLIB_E_NONE` repeats the wait; another return exits it.
  The idle callback is copied to data handles only when the configured timeout is nonzero.
- The transfer callback is active only if both a callback and nonzero byte threshold are set. It is called when bytes
  accumulated since the prior callback become strictly greater than the threshold, receives the total transfer count,
  and resets the interval count. Returning zero stops that read/write helper.
- The log callback sees control-channel input and output. It can receive the `PASS` command with the supplied password;
  callback sinks must treat this as sensitive data.
- The certificate callback runs after the TLS handshake and can accept/reject the presented peer certificate.

Keep the callback argument alive for the entire period in which callbacks can execute. Avoid blocking or re-entering the
same session from a callback.

## Tests and Evidence

`FTPLIBPP_BUILD_TESTS` enables the CxxTest subdirectory if CxxTest is found. The existing suite checks empty-host
connection failure and has network-dependent cases for login, listing into a buffer, and downloading into a buffer from
a hard-coded public FTP host. These cases are not hermetic and do not cover every public API, TLS policy, active mode,
FXP, or partial I/O behavior.

No FTP server interoperability, TLS certificate policy, or network failure behavior should be described as validated
unless exercised against a controlled test server.

## Security and Limitations

- Plain FTP transmits commands and credentials without encryption. The parent camera-controller adapter currently uses
  `connect()`, `login()`, and `put()` without negotiating TLS.
- TLS peer verification is disabled by default; applications need their own certificate policy.
- The log callback can receive credentials in the `PASS` command. Redact before storing or forwarding logs.
- The named service lookup for a nonnumeric port is not null-checked. Use a numeric port.
- Control/data writes call `write`, `send`, or `SSL_write` once in several paths; short writes are possible. High-level
  file uploads stop after a short write but may return the data-close result rather than the incomplete-write error.
- Download helpers do not return a transferred byte count, and some local I/O failures are not consistently propagated.
- Fixed-buffer APIs have caller-selected capacity and no output length.
- `FTPLIB_E_READ_FAILURE` is declared but is not a uniform read result. Raw reads can return zero for EOF, failure, or a
  callback stop.
- Errors are not exposed through a structured public error object. `last_response()` is the only public response accessor;
  some failures are also printed to standard error/output.
- No general timeout, IPv6 path, thread-safety guarantee, or broad FTP server compatibility matrix is implemented.

These are source observations, not protocol guarantees. Where the public API does not express a behavior, consult the
implementation before relying on it.
