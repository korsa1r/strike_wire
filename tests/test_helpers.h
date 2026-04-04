#pragma once

#include <QByteArray>
#include <cstdint>
#include <cstring>

namespace TestHelpers {

inline QByteArray makeIpv4TcpPacket(
    uint8_t srcIp0, uint8_t srcIp1, uint8_t srcIp2, uint8_t srcIp3,
    uint8_t dstIp0, uint8_t dstIp1, uint8_t dstIp2, uint8_t dstIp3,
    uint16_t srcPort, uint16_t dstPort,
    uint32_t seqNum = 1000, uint8_t tcpFlags = 0x10,
    const QByteArray &payload = {})
{
    int totalLen = 20 + 20 + payload.size();
    QByteArray pkt(40, '\0');
    uint8_t *d = reinterpret_cast<uint8_t *>(pkt.data());

    d[0]  = 0x45;
    d[2]  = (totalLen >> 8) & 0xFF;
    d[3]  = totalLen & 0xFF;
    d[6]  = 0x40;
    d[8]  = 64;
    d[9]  = 6;
    d[12] = srcIp0; d[13] = srcIp1; d[14] = srcIp2; d[15] = srcIp3;
    d[16] = dstIp0; d[17] = dstIp1; d[18] = dstIp2; d[19] = dstIp3;

    d[20] = (srcPort >> 8) & 0xFF;
    d[21] = srcPort & 0xFF;
    d[22] = (dstPort >> 8) & 0xFF;
    d[23] = dstPort & 0xFF;
    d[24] = (seqNum >> 24) & 0xFF;
    d[25] = (seqNum >> 16) & 0xFF;
    d[26] = (seqNum >> 8)  & 0xFF;
    d[27] = seqNum & 0xFF;
    d[32] = 0x50;
    d[33] = tcpFlags;
    d[34] = 0xFF; d[35] = 0xFF;

    pkt.append(payload);
    d = reinterpret_cast<uint8_t *>(pkt.data());
    d[2] = (pkt.size() >> 8) & 0xFF;
    d[3] = pkt.size() & 0xFF;

    return pkt;
}

inline QByteArray makeIpv4UdpPacket(
    uint8_t srcIp0, uint8_t srcIp1, uint8_t srcIp2, uint8_t srcIp3,
    uint8_t dstIp0, uint8_t dstIp1, uint8_t dstIp2, uint8_t dstIp3,
    uint16_t srcPort, uint16_t dstPort,
    const QByteArray &payload = {})
{
    int udpLen = 8 + payload.size();
    int totalLen = 20 + udpLen;
    QByteArray pkt(28, '\0');
    uint8_t *d = reinterpret_cast<uint8_t *>(pkt.data());

    d[0]  = 0x45;
    d[2]  = (totalLen >> 8) & 0xFF;
    d[3]  = totalLen & 0xFF;
    d[6]  = 0x40;
    d[8]  = 64;
    d[9]  = 17;
    d[12] = srcIp0; d[13] = srcIp1; d[14] = srcIp2; d[15] = srcIp3;
    d[16] = dstIp0; d[17] = dstIp1; d[18] = dstIp2; d[19] = dstIp3;

    d[20] = (srcPort >> 8) & 0xFF;
    d[21] = srcPort & 0xFF;
    d[22] = (dstPort >> 8) & 0xFF;
    d[23] = dstPort & 0xFF;
    d[24] = (udpLen >> 8) & 0xFF;
    d[25] = udpLen & 0xFF;

    pkt.append(payload);
    return pkt;
}

}
