#include "tcp.h"

TcpClient::TcpClient(std::string host, unsigned short port)
    : io_context_(), socket_(io_context_), host_(std::move(host)), port_(port) {
}

void TcpClient::connect() {
    using boost::asio::ip::tcp;
    tcp::resolver resolver(io_context_);
    auto endpoint_results = resolver.resolve(host_, std::to_string(port_));
    boost::asio::connect(socket_, endpoint_results); 
}

void TcpClient::write_all(const std::vector<unsigned char>& data) {
    boost::asio::write(socket_, boost::asio::buffer(data.data(), data.size())); 
}

void TcpClient::read_exact(std::size_t n, std::vector<unsigned char>& out) {
    out.resize(n);
    boost::asio::read(socket_, boost::asio::buffer(out.data(), n)); 
}

void TcpClient::close() noexcept {
    boost::system::error_code ec;
    socket_.close(ec);
}
