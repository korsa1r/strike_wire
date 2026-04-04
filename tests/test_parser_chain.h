#pragma once
#include <QObject>

class TestParserChain : public QObject {
    Q_OBJECT
private slots:
    void parseEmpty();
    void parseIpv4Tcp();
    void parseIpv4Udp();
    void parseIpv4TcpHttp();
    void parseIpv4UdpDns();
    void parseTruncated();
    void parseSetsProtocolFlags();
    void parseSetsPortsAndIps();
    void parseTlsPort();
    void parseSshBanner();
    void parseSshKexInit();
    void parseSshEncrypted();
    void parseMalformedIpv4Header();
    void parseZeroLengthPayload();
    void parseHttpNonStandardPort();
};
