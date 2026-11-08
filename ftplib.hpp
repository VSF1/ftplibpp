/***************************************************************************
                          ftplib.h  -  description
                             -------------------
    begin                : Son Jul 27 2003 copyright            : (C) 2013 by magnus kulke email                :
    mkulke@gmail.com
 ***************************************************************************/

/***************************************************************************
 *                                                                         *
 *   This program is free software; you can redistribute it and/or modify  * it under the terms of the GNU Lesser
 *   General Public License as        * published by the Free Software Foundation; either version 2.1 of the  * License,
 *   or (at your option) any later version.                       *
 *                                                                         *
 ***************************************************************************/

/***************************************************************************
 * Note: ftplib, on which ftplibpp was originally based upon used to be    * licensed as GPL 2.0 software, as of Jan.
 * 26th 2013 its author Thomas    * Pfau allowed the distribution of ftplib via LGPL. Thus the license of   * ftplibpp
 * changed aswell.                                                *
 ***************************************************************************/

#ifndef FTPLIB_HPP_
#define FTPLIB_HPP_

#if defined(_WIN32)
    #if BUILDING_DLL
        # define DLLIMPORT __declspec (dllexport)
    #else /* Not BUILDING_DLL */
        # define DLLIMPORT __declspec (dllimport)
    #endif /* Not BUILDING_DLL */
    #include <time.h>
#endif

#include <string>
#include <filesystem>

#ifndef _WIN32
    #include <unistd.h>
#include <sys/time.h>

#define DLLIMPORT
#endif

#ifdef NOLFS
    #define off64_t long
    #define fseeko64 fseek
    #define fopen64 fopen
#endif

#if defined(__APPLE__)
    #define off64_t __darwin_off_t
    #define fseeko64 fseeko
    #define fopen64 fopen
#endif

#include <sys/types.h>

#define FTPLIB_OK                       (1)
#define FTPLIB_E_NONE                   (FTPLIB_OK)
#define FTPLIB_E_ERROR                  (0)
#define FTPLIB_E_INVALID_IO_OPERATION   (-1)
#define FTPLIB_E_SSL_NOT_SUPPORTED      (-100)
#define FTPLIB_E_NO_ANSWER              (-200)
#define FTPLIB_E_READ_FAILURE           (-201)

// SSL
typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct bio_st BIO;
typedef struct x509_st X509;

typedef int (*FtpCallbackXfer)(off64_t xfered, void *arg);
typedef int (*FtpCallbackIdle)(void *arg);
typedef void (*FtpCallbackLog)(const char *str, void* arg, bool out);
// SSL
typedef bool (*FtpCallbackCert)(void *arg, X509 *cert);

typedef struct ftphandle *ftphandle_t;

struct ftphandle {
    char *cput, *cget;
    int handle;
    int cavail, cleft;
    char *buf;
    int dir;
    ftphandle_t ctrl;
    int cmode;
    struct timeval idletime;
    FtpCallbackXfer xfercb;
    FtpCallbackIdle idlecb;
    FtpCallbackLog logcb;
    void *cbarg;
    off64_t xfered;
    off64_t cbbytes;
    off64_t xfered1;
    std::string response;  // stores the response from the server
    std::string errormsg;  // stores the internal eror message
// SSL
    SSL* ssl;
    SSL_CTX* ctx;
    BIO* sbio;
    int tlsctrl;
    int tlsdata;
    FtpCallbackCert certcb;

    off64_t offset;
    bool correctpasv;
};

class DLLIMPORT ftplib {
 public:
    enum accesstype {
        accesstype_dir = 1,
        accesstype_dirverbose,
        accesstype_fileread,
        accesstype_filewrite,
        accesstype_filereadappend,
        accesstype_filewriteappend
    };

    enum transfermode {
        transfermode_ascii = 'A',
        transfermode_image = 'I'
    };

    enum connmode {
        connmode_pasv = 1,
        connmode_port
    };

    enum fxpmethod {
        fxpmethod_defaultfxp = 0,
        fxpmethod_alternativefxp
    };

    enum dataencryption {
        dataencryption_unencrypted = 0,
        dataencryption_secure
    };

    ftplib();
    virtual ~ftplib();

    /// @brief  Returns the last response from the server
    ///
    /// @return  The last response as a string
    const std::string last_response() noexcept;

    /// @brief  Returns the last error message from the server
    ///
    /// @return  The last error message as a string
    const std::string last_error() noexcept;

    /// @brief  Connects to the specified FTP host
    ///
    /// @param  host  The hostname or IP address of the FTP server
    ///
    /// @return  0 on success, non-zero on failure
    int connect(const std::string &host);

    /// @brief  Checks if the FTP connection is currently established
    ///
    /// @return True if connected, false otherwise
    bool is_connected() const noexcept;

    /// @brief  Logs in to the FTP server with the specified username and password
    ///
    /// @param  user  The username for authentication
    /// @param  pass  The password for authentication
    ///
    /// @return  0 on success, non-zero on failure
    int login(const std::string &user, const std::string &pass);

    /// @brief  Sends a SITE command to the FTP server
    ///
    /// @param  cmd  The SITE command to send
    ///
    /// @return  0 on success, non-zero on failure
    int site(const std::string &cmd);

    /// @brief  Sends a raw command to the FTP server
    ///
    /// @param  cmd  The command to send
    ///
    /// @return  0 on success, non-zero on failure
    int raw(const std::string &cmd);

    /// @brief  Retrieves the system type of the FTP server
    ///
    /// @param  buf  Pointer to a string to store the system type
    ///
    /// @return  0 on success, non-zero on failure
    int systype(std::string *buf);

    /// @brief  Creates a directory on the FTP server
    ///
    /// @param  path  The path of the directory to create
    ///
    /// @return  0 on success, non-zero on failure
    int mkdir(const std::string &path);

    /// @brief  Changes the current working directory on the FTP server
    ///
    /// @param path  The path of the directory to change to
    ///
    /// @return  0 on success, non-zero on failure
    int chdir(const std::string &path);

    /// @brief  Changes the current working directory to the parent directory
    ///
    /// @return  0 on success, non-zero on failure
    int cdup();

    /// @brief  Removes a directory on the FTP server
    ///
    /// @param  path  The path of the directory to remove
    ///
    /// @return  0 on success, non-zero on failure
    int rmdir(const std::string &path);

    /// @brief  Retrieves the current working directory on the FTP server
    ///
    /// @param path  Pointer to a string to store the current directory
    ///
    /// @return  0 on success, non-zero on failure
    int pwd(std::string *path);

    /// @brief  Retrieves a list of files in the specified directory on the FTP server and writes it to an output file
    ///
    /// @param  outputfile  The path of the output file to store the list
    /// @param  path  The path of the directory to list
    ///
    /// @return  0 on success, non-zero on failure
    int nlst(const std::filesystem::path &outputfile, const std::string &path);

    /// @brief  Retrieves a list of files in the specified directory on the FTP server and writes it to a buffer
    ///
    /// @param  buffer  Pointer to the buffer to store the list
    /// @param  size    Size of the buffer
    /// @param  path    The path of the directory to list
    ///
    /// @return  0 on success, non-zero on failure
    int nlst(void *buffer, std::size_t size, const std::string &path);

    /// @brief  Retrieves a list of files in the specified directory on the FTP server and writes it to a string
    ///
    /// @param  str  Pointer to the string to store the list
    /// @param  path  The path of the directory to list
    ///
    /// @return  0 on success, non-zero on failure
    int nlst(std::string *str, const std::string &path);

    /// @brief  Retrieves a detailed list of files in the specified directory on the FTP server and writes it to an output file
    ///
    /// @param  outputfile  The path of the output file to store the list
    /// @param  path  The path of the directory to list
    ///
    /// @return  0 on success, non-zero on failure
    int dir(const std::filesystem::path &outputfile, const std::string &path);

    /// @brief  Retrieves a detailed list of files in the specified directory on the FTP server and writes it to a buffer
    ///
    /// @param  buffer  Pointer to the buffer to store the list
    /// @param  size    Size of the buffer
    /// @param  path    The path of the directory to list
    ///
    /// @return  0 on success, non-zero on failure
    int dir(void *buffer, std::size_t size, const std::string &path);

    /// @brief  Retrieves the size of the specified file on the FTP server
    ///
    /// @param  path  The path of the file
    /// @param  size  Pointer to an integer to store the size
    /// @param  mode  Transfer mode
    ///
    /// @return  0 on success, non-zero on failure
    int size(const std::string &path, int *size, transfermode mode);

    /// @brief  Retrieves the modification date of the specified file on the FTP server
    ///
    /// @param  path  The path of the file
    /// @param  dt    Pointer to a string to store the modification date
    ///
    /// @return  0 on success, non-zero on failure
    int moddate(const std::string &path, std::string *dt);

    /// @brief  Retrieves a file from the FTP server and writes it to a local file
    ///
    /// @param  outputfile  The path of the local file to store the retrieved data
    /// @param  path        The path of the file on the FTP server
    /// @param  mode        Transfer mode
    /// @param  offset      Offset to start the transfer from (default is 0)
    ///
    /// @return  0 on success, non-zero on failure
    int get(const std::filesystem::path &outputfile, const std::string &path, transfermode mode, off64_t offset = 0);
    /// @brief  Retrieves a file from the FTP server and writes it to a buffer
    ///
    /// @param  buffer  Pointer to the buffer to store the retrieved data
    /// @param  size    Size of the buffer
    /// @param  path    The path of the file on the FTP server
    /// @param  mode    Transfer mode
    /// @param  offset  Offset to start the transfer from (default is 0)
    ///
    /// @return  0 on success, non-zero on failure
    int get(void *buffer, std::size_t size, const std::string &path, transfermode mode, off64_t offset = 0);

    /// @brief  Sends a local file to the FTP server
    ///
    /// @param  inputfile  The path of the local file to send
    /// @param  path       The path of the file on the FTP server
    /// @param  mode       Transfer mode
    /// @param  offset     Offset to start the transfer from (default is 0)
    ///
    /// @return  0 on success, non-zero on failure
    int put(const std::filesystem::path &inputfile, const std::string &path, transfermode mode, off64_t offset = 0);

    /// @brief  Sends a buffer to the FTP server as a file
    ///
    /// @param  buffer  Pointer to the buffer containing the data to send
    /// @param  size    Size of the buffer
    /// @param  path    The path of the file on the FTP server
    /// @param  mode    Transfer mode
    /// @param  offset  Offset to start the transfer from (default is 0)
    ///
    /// @return  0 on success, non-zero on failure
    int put(void *buffer, std::size_t size, const std::string &path, transfermode mode, off64_t offset = 0);

    /// @brief  Renames a file on the FTP server
    ///
    /// @param  src  The current path of the file on the FTP server
    /// @param  dst  The new path of the file on the FTP server
    ///
    /// @return  0 on success, non-zero on failure
    int rename(const std::string &src, const std::string &dst);

    /// @brief  Deletes a file on the FTP server
    ///
    /// @param  src  The path of the file on the FTP server to delete
    ///
    /// @return  0 on success, non-zero on failure
    int del(const std::string &src);

    /// @brief  Closes the connection to the FTP server
    ///
    /// @return  0 on success, non-zero on failure
    int quit();

    /// @brief  Sets the callback function for idle events
    ///
    /// @param  pointer  The callback function
    void SetCallbackIdleFunction(FtpCallbackIdle pointer);

    /// @brief  Sets the callback function for log events
    ///
    /// @param  pointer  The callback function
    void SetCallbackLogFunction(FtpCallbackLog pointer);

    /// @brief  Sets the callback function for transfer events
    ///
    /// @param  pointer  The callback function
    void SetCallbackXferFunction(FtpCallbackXfer pointer);

    /// @brief  Sets the callback argument
    ///
    /// @param  arg  The callback argument
    void SetCallbackArg(void *arg);

    /// @brief  Sets the number of bytes transferred
    ///
    /// @param  bytes  The number of bytes
    void SetCallbackBytes(off64_t bytes);

    /// @brief  Enables correct passive mode
    void SetCorrectPasv();

    /// @brief  Disables correct passive mode
    void UnsetCorrectPasv();

    /// @brief  Sets the idle time for the callback
    ///
    /// @param  time  The idle time
    void SetCallbackIdletime(int time);

    /// @brief  Sets the connection mode
    ///
    /// @param  mode  The connection mode
    void SetConnmode(connmode mode);

    /// @brief  Performs an FXP transfer between two FTP servers
    ///
    /// @param  src  The source FTP connection
    /// @param  dst  The destination FTP connection
    /// @param  pathSrc  The source file path
    /// @param  pathDst  The destination file path
    /// @param  mode  The transfer mode
    /// @param  method  The FXP method
    ///
    /// @return  0 on success, non-zero on failure
    static int Fxp(ftplib *src, ftplib *dst, const std::string &pathSrc, const std::string &pathDst, transfermode mode,
             fxpmethod method);

    /// @brief  Opens a file on the FTP server
    ///
    /// @param path  The file path on the FTP server
    /// @param type  The access type (read/write)
    /// @param mode  The transfer mode (binary/ascii)
    /// @return  The file handle on success, or an invalid handle on failure
    ftphandle_t RawOpen(const std::filesystem::path &path, accesstype type, transfermode mode);

    /// @brief  Closes a file on the FTP server
    ///
    /// @param handle  The file handle to close
    ///
    /// @return  0 on success, non-zero on failure
    int RawClose(ftphandle_t handle);

    /// @brief  Writes data to a file on the FTP server
    ///
    /// @param buf  The buffer containing the data to write
    /// @param len  The length of the data to write
    /// @param handle  The file handle to write to
    ///
    /// @return  0 on success, non-zero on failure
    int RawWrite(const void* buf, int len, ftphandle_t handle);
    
    /// @brief  Reads data from a file on the FTP server
    ///
    /// @param buf  The buffer to store the read data
    /// @param max  The maximum number of bytes to read
    /// @param handle  The file handle to read from
    ///
    /// @return  The number of bytes read on success, or a negative value on failure
    int RawRead(void* buf, int max, ftphandle_t handle);
// SSL

    /// @brief  Sets the data encryption mode for the FTP connection
    ///
    /// @param enc  The data encryption mode to set
    ///
    /// @return  0 on success, non-zero on failure
    int SetDataEncryption(dataencryption enc);

    /// @brief  Negotiates the encryption mode for the FTP connection
    ///
    /// @return  0 on success, non-zero on failure
    int NegotiateEncryption();

    /// @brief  Sets the callback function for certificate verification
    ///
    /// @param pointer  The callback function to set
    ///
    /// @return  None
    void SetCallbackCertFunction(FtpCallbackCert pointer);

 private:
    ftphandle_t m_handle;

    /// @brief  Performs a file transfer operation on the FTP server
    ///
    /// @param buffer  The buffer containing the data to transfer
    /// @param size  The size of the data in the buffer
    /// @param path  The path of the file on the FTP server
    /// @param hcontrol  The control connection handle
    /// @param type  The access type (read/write)
    /// @param mode  The transfer mode (binary/ascii)
    ///
    /// @return  0 on success, non-zero on failure
    int FtpXfer(void *buffer, size_t size, const std::string &path, ftphandle_t hcontrol, accesstype type,
            transfermode mode);

    /// @brief  Performs a file transfer operation on the FTP server using a local file
    ///
    /// @param localfile  The path to the local file to transfer
    /// @param path  The path of the file on the FTP server
    /// @param hcontrol  The control connection handle
    /// @param type  The access type (read/write)
    /// @param mode  The transfer mode (binary/ascii)
    ///
    /// @return  0 on success, non-zero on failure
    int FtpXfer(const std::filesystem::path &localfile, const std::string &path, ftphandle_t hcontrol,
            accesstype type, transfermode mode);

    /// @brief  Performs a file transfer operation on the FTP server using a string
    ///
    /// @param str  The string containing the data to transfer
    /// @param path  The path of the file on the FTP server
    /// @param hcontrol  The control connection handle
    /// @param type  The access type (read/write)
    /// @param mode  The transfer mode (binary/ascii)
    ///
    /// @return  0 on success, non-zero on failure
    int FtpXfer(std::string *str, const std::string &path, ftphandle_t hcontrol, accesstype type, transfermode mode);

    int FtpOpenPasv(ftphandle_t hcontrol, ftphandle_t *hdata, transfermode mode, int dir, const std::string &cmd);
    int FtpSendCmd(const std::string &cmd, char expresp, ftphandle_t hcontrol);
    int FtpAcceptConnection(ftphandle_t hdata, ftphandle_t hcontrol);
    int FtpOpenPort(ftphandle_t ncontrol, ftphandle_t *hdata, transfermode mode, int dir, const std::string &cmd);
    std::size_t FtpRead(void *buf, size_t max, ftphandle_t hdata);
    std::size_t FtpRead(std::string *str, ftphandle_t hdata);
    size_t FtpWrite(const std::string &buf, ftphandle_t hdata);
    size_t FtpWrite(const void *buf, size_t len, ftphandle_t hdata);
    int FtpAccess(const std::string &path, accesstype type, transfermode mode, ftphandle_t hcontrol,
            ftphandle_t *hdata);
    int FtpClose(ftphandle_t hdata);

    /// @brief wait for socket to become ready
    ///
    /// @details This function waits until the socket is ready for reading or writing depending on the value of the
    /// ftphandle_t::dir member of the ftphandle_t object. If the ftphandle_t::idlecb member is not NULL, that function
    /// is called for each iteration of the loop, until the socket becomes ready, or the timeout is reached.
    ///
    /// @param[in] ctl the ftphandle_t object
    ///
    /// @returns FTPLIB_E_NONE if the socket is ready, FTPLIB_E_ERROR otherwise
    int socket_wait(ftphandle_t ctl);

    /// @brief  Reads a line from the control connection.
    ///
    /// @param[out] buf A pointer to a std::string where the line is stored. /
    //@param[in]  ctl A pointer to a ftphandle containing the control connection.
    ///
    /// @returns The size of the line on success. /         FTPLIB_E_ERROR on general error. /
    //FTPLIB_E_INVALID_IO_OPERATION on io error.
    ssize_t read_line(std::string *buf, ftphandle_t ctl);

    /// @brief Writes a line to the data connection.
    ///
    /// @param[in] buf A reference to a std::string containing the line to write. @param[in] hdata The handle to the
    /// data connection.
    ///
    /// @returns The number of bytes written on success, or a negative value on error.
    ssize_t write_line(const std::string &buf, ftphandle_t hdata);
    ssize_t write_line(const char *buf, size_t len, ftphandle_t hdata);
    int read_resp(char c, ftphandle_t hcontrol);
    std::string sprint_rest(off64_t offset);
    void clear_handle(ftphandle_t handle);
    int correct_pasv_response(unsigned char *v);
 
    void ssl_init_lib();
    void ssl_init_handle();
    void ssl_term_handle();
 
    /// @brief Update the error message of the ftplib object
    void update_errormsg(const std::string &prefix = "");
 
    /// @brief Update the error message of the target object
    ///
    /// @param[in] target A pointer to the ftphandle object whose error message is to be updated. @param[in] prefix An
    /// optional prefix to prepend to the error message.
    ///
    /// @returns void
    void update_errormsg(ftphandle_t target, const std::string &prefix = "");
};

#endif  // FTPLIB_HPP_
