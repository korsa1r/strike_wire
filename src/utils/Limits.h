#pragma once

#include <cstdint>

namespace Limits {

namespace Capture {
    static constexpr int      kMaxPackets               = 100000;
    static constexpr int      kMaxPacketSize            = 65535;
    static constexpr int      kFlushIntervalMs          = 100;
    static constexpr int      kTimestampRefreshCount    = 100;
    static constexpr int      kTimestampCacheMs         = 50;
    static constexpr int      kBatchReserve             = 512;
    static constexpr int      kProcessResolveMaxRetries = 6;
    static constexpr int      kMaxUnresolvedRetries     = 256;
    static constexpr int      kProcessRefreshMs         = 500;
    static constexpr int      kMaxProcessNameCache      = 50000;
    static constexpr int      kWinDivertQueueLen        = 16384;
    static constexpr int      kWinDivertQueueSize       = 33554432;
    static constexpr int      kWinDivertQueueTime       = 8000;
}

namespace Stream {
    static constexpr int      kMaxTcpStreams            = 50000;
    static constexpr int      kMaxUdpStreams            = 50000;
    static constexpr int      kMaxIcmpConversations     = 50000;
    static constexpr int      kMaxIpConversations       = 50000;
    static constexpr uint32_t kMaxBytesPerHalfStream    = 10 * 1024 * 1024;
    static constexpr uint32_t kMaxGapZeroPad            = 64 * 1024;
    static constexpr int      kMaxStreamHtmlSize        = 512 * 1024;
    static constexpr int      kMaxSegmentsPerStream     = 100000;
}

namespace Tls {
    static constexpr int      kMaxProxyConnections      = 256;
    static constexpr int      kMaxCertCache             = 200;
    static constexpr int      kRsaKeyBits               = 2048;
    static constexpr long     kCaValiditySeconds        = 10L * 365 * 24 * 3600;
    static constexpr int      kHandshakeTimeoutMs       = 10000;
    static constexpr int      kMaxClientHelloSize       = 16384;
    static constexpr int      kRelayBufferSize          = 16384;
    static constexpr int      kMaxSessions              = 500;
    static constexpr int      kSessionExpirySeconds     = 300;
    static constexpr int      kMitmBatchReserve         = 64;
    static constexpr int      kMitmFlushIntervalMs      = 100;
    static constexpr uint32_t kAltPortOffset            = 10000;
    static constexpr uint32_t kAltPortFallback          = 40000;
    static constexpr int      kPortMappingSweepSeconds  = 30;
    static constexpr int      kPortMappingExpirySeconds = 60;
    static constexpr int      kRedirectorMaxRetries     = 3;
    static constexpr long     kDomainCertValiditySeconds = 90L * 24 * 3600;
}

namespace Pcap {
    static constexpr int      kMaxImportPackets    = 10000000;
    static constexpr uint32_t kMaxPcapngBlockSize  = 64 * 1024 * 1024;
}

namespace Log {
    static constexpr int      kMaxLogFiles              = 10;
    static constexpr int64_t  kMaxLogFileSize           = 5 * 1024 * 1024;
    static constexpr int      kMaxConsoleEntries        = 10000;
    static constexpr int      kMaxEtwEntries            = 50000;
    static constexpr int      kEtwExpirySeconds         = 120;
}

static constexpr int kThreadShutdownMs = 3000;

inline bool isServerPort(uint16_t p) {
    return p < 1024 || p == 8080 || p == 8443 || p == 3306
        || p == 5432 || p == 6379 || p == 27017;
}

}
