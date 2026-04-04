#include "PcapFile.h"
#include "log/Logger.h"
#include "utils/Limits.h"
#include <QFile>
#include <QDataStream>
#include <QtEndian>
#include <cstring>
#include <windivert.h>

static constexpr uint32_t PCAP_MAGIC_LE       = 0xA1B2C3D4;
static constexpr uint32_t PCAP_MAGIC_BE       = 0xD4C3B2A1;
static constexpr uint32_t PCAPNG_BOM           = 0x1A2B3C4D;
static constexpr uint32_t PCAPNG_SHB_TYPE      = 0x0A0D0D0A;
static constexpr uint32_t PCAPNG_IDB_TYPE      = 0x00000001;
static constexpr uint32_t PCAPNG_EPB_TYPE      = 0x00000006;
static constexpr uint16_t LINKTYPE_RAW         = 101;
static constexpr uint16_t LINKTYPE_ETHERNET    = 1;
static constexpr int      ETHERNET_HEADER_LEN  = 14;

static inline uint16_t maybeSwap16(uint16_t v, bool swap) {
    return swap ? qbswap(v) : v;
}
static inline uint32_t maybeSwap32(uint32_t v, bool swap) {
    return swap ? qbswap(v) : v;
}
static inline uint64_t maybeSwap64(uint64_t v, bool swap) {
    return swap ? qbswap(v) : v;
}

bool PcapFile::writeClassicPcap(const QString &path,
                                const std::vector<std::shared_ptr<Packet>> &packets,
                                QString &error)
{
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        error = file.errorString();
        Logger::instance().error("PCAP write failed: " + error);
        return false;
    }

    struct PcapGlobalHeader {
        uint32_t magic_number  = PCAP_MAGIC_LE;
        uint16_t version_major = 2;
        uint16_t version_minor = 4;
        int32_t  thiszone      = 0;
        uint32_t sigfigs       = 0;
        uint32_t snaplen       = 65535;
        uint32_t network       = LINKTYPE_RAW;
    };
    static_assert(sizeof(PcapGlobalHeader) == 24);

    PcapGlobalHeader gh;
    file.write(reinterpret_cast<const char *>(&gh), sizeof(gh));

    struct PcapRecordHeader {
        uint32_t ts_sec;
        uint32_t ts_usec;
        uint32_t incl_len;
        uint32_t orig_len;
    };
    static_assert(sizeof(PcapRecordHeader) == 16);

    for (const auto &pkt : packets) {
        if (!pkt) continue;

        QByteArray data = pkt->rawData;
        if (!pkt->isSynthetic && !data.isEmpty()) {
            WinDivertHelperCalcChecksums(
                reinterpret_cast<uint8_t *>(data.data()),
                static_cast<UINT>(data.size()), nullptr, 0);
        }

        PcapRecordHeader rh{};
        qint64 msecsSinceEpoch = pkt->timestamp.toMSecsSinceEpoch();
        rh.ts_sec  = static_cast<uint32_t>(msecsSinceEpoch / 1000);
        rh.ts_usec = static_cast<uint32_t>((msecsSinceEpoch % 1000) * 1000);
        rh.incl_len = static_cast<uint32_t>(data.size());
        rh.orig_len = rh.incl_len;

        file.write(reinterpret_cast<const char *>(&rh), sizeof(rh));
        file.write(data);
    }

    file.close();
    return true;
}

static bool readClassicPcap(QFile &file, bool swap,
                            std::vector<std::shared_ptr<Packet>> &packets,
                            QString &error)
{
    char ghBuf[20];
    if (file.read(ghBuf, 20) != 20) {
        error = "Truncated pcap global header";
        return false;
    }

    uint16_t vMajor, vMinor;
    uint32_t snaplen, network;
    std::memcpy(&vMajor, ghBuf + 0, 2);
    std::memcpy(&vMinor, ghBuf + 2, 2);
    std::memcpy(&snaplen, ghBuf + 12, 4);
    std::memcpy(&network, ghBuf + 16, 4);

    vMajor  = maybeSwap16(vMajor, swap);
    vMinor  = maybeSwap16(vMinor, swap);
    network = maybeSwap32(network, swap);

    bool isEthernet = (network == LINKTYPE_ETHERNET);

    while (!file.atEnd()) {
        char rhBuf[16];
        qint64 n = file.read(rhBuf, 16);
        if (n == 0) break;
        if (n < 16) {
            error = "Truncated pcap record header";
            return false;
        }

        uint32_t ts_sec, ts_usec, incl_len, orig_len;
        std::memcpy(&ts_sec,   rhBuf + 0,  4);
        std::memcpy(&ts_usec,  rhBuf + 4,  4);
        std::memcpy(&incl_len, rhBuf + 8,  4);
        std::memcpy(&orig_len, rhBuf + 12, 4);

        ts_sec   = maybeSwap32(ts_sec, swap);
        ts_usec  = maybeSwap32(ts_usec, swap);
        incl_len = maybeSwap32(incl_len, swap);

        if (incl_len > 65535) {
            error = QString("Invalid packet length: %1").arg(incl_len);
            return false;
        }

        QByteArray data = file.read(incl_len);
        if (data.size() < static_cast<int>(incl_len)) {
            error = "Truncated packet data";
            return false;
        }

        if (isEthernet) {
            if (data.size() <= ETHERNET_HEADER_LEN) continue;

            uint16_t etherType;
            std::memcpy(&etherType, data.constData() + 12, 2);
            etherType = qFromBigEndian(etherType);

            if (etherType != 0x0800 && etherType != 0x86DD)
                continue;

            data = data.mid(ETHERNET_HEADER_LEN);
        }

        auto pkt = std::make_shared<Packet>();
        pkt->rawData = data;
        qint64 msecs = static_cast<qint64>(ts_sec) * 1000 + ts_usec / 1000;
        pkt->timestamp = QDateTime::fromMSecsSinceEpoch(msecs, Qt::UTC);
        packets.push_back(std::move(pkt));

        if (static_cast<int>(packets.size()) > Limits::Pcap::kMaxImportPackets) {
            error = QStringLiteral("File exceeds maximum packet count");
            return false;
        }
    }

    return true;
}

static bool readPcapng(QFile &file,
                       std::vector<std::shared_ptr<Packet>> &packets,
                       QString &error)
{
    char lenBuf[4];
    if (file.read(lenBuf, 4) != 4) {
        error = "Truncated pcapng SHB"; return false;
    }
    uint32_t shbBlockLen;
    std::memcpy(&shbBlockLen, lenBuf, 4);

    char bomBuf[4];
    if (file.read(bomBuf, 4) != 4) {
        error = "Truncated pcapng SHB BOM"; return false;
    }
    uint32_t bom;
    std::memcpy(&bom, bomBuf, 4);

    bool swap = false;
    if (bom == PCAPNG_BOM) {
        swap = false;
    } else if (qbswap(bom) == PCAPNG_BOM) {
        swap = true;
    } else {
        error = "Invalid pcapng byte order magic";
        return false;
    }

    shbBlockLen = maybeSwap32(shbBlockLen, swap);

    int shbRemaining = static_cast<int>(shbBlockLen) - 12;
    if (shbRemaining > 0)
        file.seek(file.pos() + shbRemaining);

    struct InterfaceInfo {
        uint32_t linkType = LINKTYPE_RAW;
        uint8_t  tsResol = 6;
    };
    std::vector<InterfaceInfo> interfaces;
    int skippedCount = 0;

    while (!file.atEnd()) {
        char blockHeader[8];
        qint64 n = file.read(blockHeader, 8);
        if (n == 0) break;
        if (n < 8) break;

        uint32_t blockType, blockLen;
        std::memcpy(&blockType, blockHeader + 0, 4);
        std::memcpy(&blockLen,  blockHeader + 4, 4);
        blockType = maybeSwap32(blockType, swap);
        blockLen  = maybeSwap32(blockLen, swap);

        if (blockLen < 12) break;
        if (blockLen > Limits::Pcap::kMaxPcapngBlockSize) {
            error = QStringLiteral("PCAPNG block too large");
            return false;
        }

        int bodyLen = static_cast<int>(blockLen) - 12;
        QByteArray body = file.read(bodyLen);
        if (body.size() < bodyLen) break;

        file.seek(file.pos() + 4);

        const uint8_t *b = reinterpret_cast<const uint8_t *>(body.constData());
        int bLen = body.size();

        if (blockType == PCAPNG_IDB_TYPE) {
            if (bLen < 8) continue;
            InterfaceInfo iface;
            uint16_t lt;
            std::memcpy(&lt, b, 2);
            iface.linkType = maybeSwap16(lt, swap);

            int optOff = 8;
            while (optOff + 4 <= bLen) {
                uint16_t optCode, optLen;
                std::memcpy(&optCode, b + optOff, 2);
                std::memcpy(&optLen,  b + optOff + 2, 2);
                optCode = maybeSwap16(optCode, swap);
                optLen  = maybeSwap16(optLen, swap);
                optOff += 4;

                if (optCode == 0) break;
                if (optCode == 9 && optLen >= 1) {
                    iface.tsResol = b[optOff];
                }
                optOff += ((optLen + 3) / 4) * 4;
            }

            interfaces.push_back(iface);
        }
        else if (blockType == PCAPNG_EPB_TYPE) {
            if (bLen < 20) continue;

            uint32_t ifaceId, tsHigh, tsLow, capturedLen;
            std::memcpy(&ifaceId,     b + 0,  4);
            std::memcpy(&tsHigh,      b + 4,  4);
            std::memcpy(&tsLow,       b + 8,  4);
            std::memcpy(&capturedLen,  b + 12, 4);
            ifaceId     = maybeSwap32(ifaceId, swap);
            tsHigh      = maybeSwap32(tsHigh, swap);
            tsLow       = maybeSwap32(tsLow, swap);
            capturedLen = maybeSwap32(capturedLen, swap);

            if (static_cast<int>(capturedLen) + 20 > bLen) { ++skippedCount; continue; }

            QByteArray data(reinterpret_cast<const char *>(b + 20), capturedLen);

            bool isEthernet = false;
            if (ifaceId < interfaces.size())
                isEthernet = (interfaces[ifaceId].linkType == LINKTYPE_ETHERNET);

            if (isEthernet) {
                if (data.size() <= ETHERNET_HEADER_LEN) continue;
                uint16_t etherType;
                std::memcpy(&etherType, data.constData() + 12, 2);
                etherType = qFromBigEndian(etherType);
                if (etherType != 0x0800 && etherType != 0x86DD)
                    continue;
                data = data.mid(ETHERNET_HEADER_LEN);
            }

            uint64_t ts = (static_cast<uint64_t>(tsHigh) << 32) | tsLow;
            uint8_t tsResol = 6;
            if (ifaceId < interfaces.size())
                tsResol = interfaces[ifaceId].tsResol;

            qint64 msecs;
            if (tsResol & 0x80) {
                int shift = tsResol & 0x7F;
                if (shift > 0)
                    msecs = static_cast<qint64>((ts * 1000) >> shift);
                else
                    msecs = static_cast<qint64>(ts * 1000);
            } else {
                if (tsResol == 6)
                    msecs = static_cast<qint64>(ts / 1000);
                else if (tsResol == 9)
                    msecs = static_cast<qint64>(ts / 1000000);
                else if (tsResol == 3)
                    msecs = static_cast<qint64>(ts);
                else {
                    uint64_t divisor = 1;
                    for (int i = 0; i < tsResol - 3; ++i) divisor *= 10;
                    msecs = (divisor > 0) ? static_cast<qint64>(ts / divisor)
                                          : static_cast<qint64>(ts);
                }
            }

            auto pkt = std::make_shared<Packet>();
            pkt->rawData = data;
            pkt->timestamp = QDateTime::fromMSecsSinceEpoch(msecs, Qt::UTC);
            packets.push_back(std::move(pkt));

            if (static_cast<int>(packets.size()) > Limits::Pcap::kMaxImportPackets) {
                error = QStringLiteral("File exceeds maximum packet count");
                return false;
            }
        }
    }

    if (skippedCount > 0)
        Logger::instance().warn(QString("PCAPng: skipped %1 truncated packet(s)").arg(skippedCount));

    return true;
}

bool PcapFile::readFile(const QString &path,
                        std::vector<std::shared_ptr<Packet>> &packets,
                        QString &error)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        error = file.errorString();
        Logger::instance().error("PCAP read failed: " + error);
        return false;
    }

    char magic[4];
    if (file.read(magic, 4) != 4) {
        error = "File too short to be a valid capture file";
        Logger::instance().error("PCAP read failed: " + error);
        return false;
    }

    uint32_t magicVal;
    std::memcpy(&magicVal, magic, 4);

    if (magicVal == PCAP_MAGIC_LE) {
        return readClassicPcap(file, false, packets, error);
    }
    if (magicVal == PCAP_MAGIC_BE) {
        return readClassicPcap(file, true, packets, error);
    }
    if (magicVal == PCAPNG_SHB_TYPE) {
        return readPcapng(file, packets, error);
    }

    error = "Unrecognized file format (not pcap or pcapng)";
    Logger::instance().error("PCAP read failed: " + error);
    return false;
}
