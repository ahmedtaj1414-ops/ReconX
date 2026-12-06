#include "TlsInspector.hpp"
#include <iostream>
#include <cstring>
#include <chrono>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <netdb.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

namespace reconx {

static std::string formatAsn1Time(const ASN1_TIME* time) {
    if (!time) return "";
    struct tm t;
    if (ASN1_TIME_to_tm(time, &t) == 1) {
        char buf[64];
        strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S UTC", &t);
        return std::string(buf);
    }
    return "";
}

static std::string getNameFromX509Name(X509_NAME* name) {
    if (!name) return "";
    char* str = X509_NAME_oneline(name, nullptr, 0);
    std::string res = str ? str : "";
    OPENSSL_free(str);
    return res;
}

TlsResult TlsInspector::inspect(const std::string& host, uint16_t port, int timeoutMs) {
    TlsResult result;
    result.hostname = host;
    result.port = port;

    // 1. Initialize OpenSSL
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    const SSL_METHOD* method = TLS_client_method();
    SSL_CTX* ctx = SSL_CTX_new(method);
    if (!ctx) {
        result.error = "Failed to create SSL Context";
        return result;
    }

    // Load system CA certificates for trust validation
    if (SSL_CTX_load_verify_locations(ctx, "/etc/ssl/certs/ca-certificates.crt", nullptr) != 1) {
        // Try default paths if specific path fails
        SSL_CTX_set_default_verify_paths(ctx);
    }

    // Set to verify peer
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);

    // 2. Resolve Host
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    int status = getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res);
    if (status != 0) {
        result.error = "DNS resolution failed for " + host;
        SSL_CTX_free(ctx);
        return result;
    }

    // 3. Connect TCP Socket
    int sockfd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sockfd < 0) {
        result.error = "Failed to create socket";
        freeaddrinfo(res);
        SSL_CTX_free(ctx);
        return result;
    }

    // Set socket timeout (receive)
    struct timeval tv;
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    if (connect(sockfd, res->ai_addr, res->ai_addrlen) < 0) {
        result.error = "TCP Connection failed to " + host + ":" + std::to_string(port);
        close(sockfd);
        freeaddrinfo(res);
        SSL_CTX_free(ctx);
        return result;
    }
    freeaddrinfo(res);

    // 4. Create SSL and attach socket
    SSL* ssl = SSL_new(ctx);
    SSL_set_fd(ssl, sockfd);

    // Enable SNI (Server Name Indication) - Very Important!
    SSL_set_tlsext_host_name(ssl, host.c_str());

    // Set hostname verification
    SSL_set1_host(ssl, host.c_str());

    // 5. Perform Handshake
    if (SSL_connect(ssl) <= 0) {
        result.error = "TLS Handshake failed. Server may not support SSL/TLS.";
        SSL_free(ssl);
        close(sockfd);
        SSL_CTX_free(ctx);
        return result;
    }

    // 6. Extract Certificate Info
    X509* cert = SSL_get_peer_certificate(ssl);
    if (cert) {
        // Subject & Issuer
        result.subject = getNameFromX509Name(X509_get_subject_name(cert));
        result.issuer = getNameFromX509Name(X509_get_issuer_name(cert));

        // Validity Dates
        result.validFrom = formatAsn1Time(X509_get0_notBefore(cert));
        result.validUntil = formatAsn1Time(X509_get0_notAfter(cert));

        // TLS Version & Cipher
        const char* version = SSL_get_version(ssl);
        result.tlsVersion = version ? version : "Unknown";
        
        const char* cipher = SSL_get_cipher_name(ssl);
        result.cipherSuite = cipher ? cipher : "Unknown";

        // Certificate Trust Validation
        long verifyResult = SSL_get_verify_result(ssl);
        result.certValid = (verifyResult == X509_V_OK);
        if (!result.certValid) {
            result.error = "Certificate trust failed: " + std::string(X509_verify_cert_error_string(verifyResult));
        }

        // Hostname Verification (already handled by SSL_set1_host)
        result.hostnameVerified = result.certValid;

        X509_free(cert);
    } else {
        result.error = "Could not extract peer certificate.";
    }

    // 7. Cleanup
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sockfd);
    SSL_CTX_free(ctx);

    return result;
}

} // namespace reconx
