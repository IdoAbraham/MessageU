#pragma once
#include <string>
#include <vector>
#include <boost/asio.hpp>


/**
 * Minimal blocking TCP client wrapper around Boost.Asio for request/response flows
 */
class TcpClient {
public:
    /**
     * Construct a TCP client bound to a remote host and port
     * @param host DNS name or IPv4 (e.g "127.0.0.1")
     * @param port Remote TCP port (1–65535)
     */
    TcpClient(std::string host, unsigned short port);

    /**
     * Resolve host, port and connect the socket
     * @throws boost::system::system_error on resolve/connect failures
     */
    void connect(); 

    /**
     * Write the entire data vector to the socket
     * @param data - Bytes to send (all bytes are written or an exception is thrown)
     * @throws boost::system::system_error on I/O failure
     */
    void write_all(const std::vector<unsigned char>& data);

    /**
     * Read exactly n bytes from the socket
     * @param n - Number of bytes to read
     * @param out - Output vector to fill with n bytes (resized as needed)
     * @throws boost::system::system_error on I/O failure or if connection closed before n bytes read
     * @throws std::bad_alloc if resizing @p out fails
	 */
    void read_exact(std::size_t n, std::vector<unsigned char>& out);

    /**
     * Close the socket (noexcept)
	 */
    void close() noexcept;

private:
    boost::asio::io_context io_context;
    boost::asio::ip::tcp::socket socket;
    std::string host;
    unsigned short port;
};
