#pragma once

#include <QByteArray>
#include <windivert.h>
#include <cstdint>
#include <cstddef>

namespace PacketEditUtils {

inline size_t findIpv6TransportOffset(const uint8_t *raw, size_t len, uint8_t &finalProto) {
    if (len < 40) { finalProto = 0; return 0; }
    uint8_t nh = raw[6];
    size_t off = 40;
    while (nh == 0 || nh == 43 || nh == 44 || nh == 51 || nh == 60) {
        if (off + 2 > len) break;
        uint8_t nextNh = raw[off];
        size_t extLen;
        if (nh == 44) extLen = 8;
        else if (nh == 51) extLen = static_cast<size_t>(raw[off + 1] + 2) * 4;
        else extLen = static_cast<size_t>(raw[off + 1] + 1) * 8;
        if (off + extLen > len) break;
        off += extLen;
        nh = nextNh;
    }
    finalProto = nh;
    return off;
}

inline void recalcLengthFields(QByteArray &rawData) {
    auto *raw = reinterpret_cast<uint8_t *>(rawData.data());
    size_t len = static_cast<size_t>(rawData.size());

    if (len >= 20) {
        uint8_t ver = (raw[0] >> 4) & 0x0F;
        if (ver == 4) {
            uint16_t totalLen = static_cast<uint16_t>(len);
            raw[2] = static_cast<uint8_t>(totalLen >> 8);
            raw[3] = static_cast<uint8_t>(totalLen & 0xFF);

            uint8_t ihl = raw[0] & 0x0F;
            size_t ipHeaderLen = static_cast<size_t>(ihl) * 4;
            if (raw[9] == 17 && ipHeaderLen + 8 <= len) {
                uint16_t udpLen = static_cast<uint16_t>(len - ipHeaderLen);
                raw[ipHeaderLen + 4] = static_cast<uint8_t>(udpLen >> 8);
                raw[ipHeaderLen + 5] = static_cast<uint8_t>(udpLen & 0xFF);
            }
        }
    }

    if (len >= 40) {
        uint8_t ver = (raw[0] >> 4) & 0x0F;
        if (ver == 6) {
            uint16_t payloadLen = static_cast<uint16_t>(len - 40);
            raw[4] = static_cast<uint8_t>(payloadLen >> 8);
            raw[5] = static_cast<uint8_t>(payloadLen & 0xFF);

            uint8_t finalProto = 0;
            size_t transportOff = findIpv6TransportOffset(raw, len, finalProto);
            if (finalProto == 17 && transportOff + 8 <= len) {
                uint16_t udpLen = static_cast<uint16_t>(len - transportOff);
                raw[transportOff + 4] = static_cast<uint8_t>(udpLen >> 8);
                raw[transportOff + 5] = static_cast<uint8_t>(udpLen & 0xFF);
            }
        }
    }
}

inline void autoRecalcChecksums(QByteArray &rawData) {
    auto *raw = reinterpret_cast<uint8_t *>(rawData.data());
    UINT pktLen = static_cast<UINT>(rawData.size());
    WinDivertHelperCalcChecksums(raw, pktLen, nullptr, 0);
}

}
