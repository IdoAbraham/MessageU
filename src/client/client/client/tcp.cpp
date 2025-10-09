#include "tcp.h"

TcpClient::TcpClient(std::string host, unsigned short port)
    : io_context(), socket(io_context), host(std::move(host)), port(port) {
}

void TcpClient::connect() {
    using boost::asio::ip::tcp;
    tcp::resolver resolver(io_context);
    auto endpoint_results = resolver.resolve(host, std::to_string(port));
    boost::asio::connect(socket, endpoint_results); 
}

void TcpClient::write_all(const std::vector<unsigned char>& data) {
    boost::asio::write(socket, boost::asio::buffer(data.data(), data.size())); 
}

void TcpClient::read_exact(std::size_t n, std::vector<unsigned char>& out) {
    out.resize(n);
    boost::asio::read(socket, boost::asio::buffer(out.data(), n)); 
}

void TcpClient::close() noexcept {
    boost::system::error_code ec;
    socket.close(ec);
}
