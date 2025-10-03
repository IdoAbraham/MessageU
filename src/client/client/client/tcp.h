#pragma once
#include <string>
#include <vector>
#include <boost/asio.hpp>

class TcpClient {
public:
    TcpClient(std::string host, unsigned short port);

    void connect();                                            
    void write_all(const std::vector<unsigned char>& data);    
    void read_exact(std::size_t n, std::vector<unsigned char>& out); 
    void close() noexcept;

private:
    boost::asio::io_context io_context_;
    boost::asio::ip::tcp::socket socket_;
    std::string host_;
    unsigned short port_;
};
