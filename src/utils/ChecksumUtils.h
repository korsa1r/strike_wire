#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>

namespace ChecksumUtils {

inline uint16_t internetChecksum(const uint8_t *data, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2)
        sum += (static_cast<uint32_t>(data[i]) << 8) | data[i + 1];
    if (len & 1)
        sum += static_cast<uint32_t>(data[len - 1]) << 8;
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<uint16_t>(~sum & 0xFFFF);
}

inline uint16_t checksumAccumulate(const uint8_t *data, size_t len, uint32_t &sum) {
    for (size_t i = 0; i + 1 < len; i += 2)
        sum += (static_cast<uint32_t>(data[i]) << 8) | data[i + 1];
    if (len & 1)
        sum += static_cast<uint32_t>(data[len - 1]) << 8;
    return 0;
}

inline bool validateIcmp(const uint8_t *data, size_t offset, size_t packetLen) {
    if (offset + 8 > packetLen) return false;
    return internetChecksum(data + offset, packetLen - offset) == 0;
}

inline bool validateIcmpV6(const uint8_t *data, size_t ipOffset, size_t transportOffset, size_t packetLen) {
    if (ipOffset + 40 > packetLen || transportOffset + 8 > packetLen) return false;

    uint32_t sum = 0;
    const uint8_t *ip6 = data + ipOffset;
    checksumAccumulate(ip6 + 8, 16, sum);
    checksumAccumulate(ip6 + 24, 16, sum);

    uint32_t icmpLen = static_cast<uint32_t>(packetLen - transportOffset);
    uint8_t lenBuf[4] = {
        static_cast<uint8_t>((icmpLen >> 24) & 0xFF),
        static_cast<uint8_t>((icmpLen >> 16) & 0xFF),
        static_cast<uint8_t>((icmpLen >> 8) & 0xFF),
        static_cast<uint8_t>(icmpLen & 0xFF)
    };
    checksumAccumulate(lenBuf, 4, sum);

    uint8_t nhBuf[4] = {0, 0, 0, 58};
    checksumAccumulate(nhBuf, 4, sum);

    checksumAccumulate(data + transportOffset, packetLen - transportOffset, sum);

    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return (static_cast<uint16_t>(~sum & 0xFFFF) == 0);
}

inline bool validateTcpUdp(const uint8_t *data, size_t packetLen,
                           size_t ipOffset, size_t transportOffset, uint8_t proto) {
    if (transportOffset >= packetLen) return false;
    uint8_t version = (data[ipOffset] >> 4) & 0x0F;
    size_t segmentLen = packetLen - transportOffset;

    uint32_t sum = 0;

    if (version == 4) {
        if (ipOffset + 20 > packetLen) return false;
        const uint8_t *ip = data + ipOffset;
        checksumAccumulate(ip + 12, 4, sum);
        checksumAccumulate(ip + 16, 4, sum);
        sum += proto;
        sum += static_cast<uint32_t>(segmentLen);
    } else if (version == 6) {
        if (ipOffset + 40 > packetLen) return false;
        const uint8_t *ip6 = data + ipOffset;
        checksumAccumulate(ip6 + 8, 16, sum);
        checksumAccumulate(ip6 + 24, 16, sum);
        uint8_t lenBuf[4] = {
            static_cast<uint8_t>((segmentLen >> 24) & 0xFF),
            static_cast<uint8_t>((segmentLen >> 16) & 0xFF),
            static_cast<uint8_t>((segmentLen >> 8) & 0xFF),
            static_cast<uint8_t>(segmentLen & 0xFF)
        };
        checksumAccumulate(lenBuf, 4, sum);
        uint8_t nhBuf[4] = {0, 0, 0, proto};
        checksumAccumulate(nhBuf, 4, sum);
    } else {
        return false;
    }

    checksumAccumulate(data + transportOffset, segmentLen, sum);

    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return (static_cast<uint16_t>(~sum & 0xFFFF) == 0);
}

}
