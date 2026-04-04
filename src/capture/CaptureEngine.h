#pragma once

#include <QObject>
#include <QMutex>
#include <QReadWriteLock>
#include <QHash>
#include <atomic>
#include <memory>
#include <deque>
#include <vector>
#include <windivert.h>
#include "model/Packet.h"
#include "parsers/ParserChain.h"
#include "rules/RulesEngine.h"
#include "filter/CaptureFilter.h"
#include "ProcessResolver.h"

class EtwProcessTracker;

struct InterceptedPacket {
    std::shared_ptr<Packet> packet;
    QByteArray rawData;
    WINDIVERT_ADDRESS addr;
};

class CaptureEngine : public QObject {
    Q_OBJECT
public:
    explicit CaptureEngine(QObject *parent = nullptr);
    ~CaptureEngine() override;

    bool reinjectPacket(Packet &packet);

    bool setCaptureFilter(const QString &filter);
    QString captureFilterError() const { return m_filterError; }

    void setSniffMode(bool sniff) { m_sniffMode.store(sniff); }
    bool isSniffMode() const { return m_sniffMode.load(); }

    void stopCapture();
    void setPaused(bool paused);
    bool isPaused() const { return m_paused.load(); }

    void setInterceptMode(bool enabled);
    bool isInterceptMode() const { return m_interceptMode.load(); }
    bool setInterceptFilter(const QString &expr);
    QString interceptFilterError() const;
    void forwardIntercepted();
    void dropIntercepted();
    void forwardInterceptedAt(int index);
    void dropInterceptedAt(int index);
    void editForwardIntercepted(const QByteArray &modifiedData);
    void editForwardInterceptedAt(int index, const QByteArray &modifiedData);
    void forwardAllIntercepted();
    void dropAllIntercepted();
    int interceptQueueSize() const;

    void forwardInterceptedByPacket(std::shared_ptr<Packet> target);
    void dropInterceptedByPacket(std::shared_ptr<Packet> target);
    void editForwardInterceptedByPacket(std::shared_ptr<Packet> target, const QByteArray &modifiedData);

    bool sendCraftedPacket(const QByteArray &data, bool outbound);

    RulesEngine &rulesEngine() { return m_rulesEngine; }
    ProcessResolver *processResolver() { return &m_processResolver; }
    void setEtwTracker(EtwProcessTracker *tracker) { m_processResolver.setEtwTracker(tracker); }
    void setPacketCounter(std::atomic<int> *counter) { m_sharedCounter = counter; }
    void setMitmPortExclusions(uint16_t proxyPort, uint16_t altPortBase, int altPortCount,
                               const QVector<uint16_t> &tlsPorts);
    void clearMitmPortExclusions();
    bool isMitmInternalPacket(const Packet &pkt) const;

    void setTlsPortMapping(uint16_t clientPort, int connId);
    void removeTlsPortMapping(uint16_t clientPort);

public slots:
    void startCapture();

signals:
    void packetsBatch(std::vector<std::shared_ptr<Packet>> packets);
    void captureError(const QString &error);
    void captureStopped();
    void packetIntercepted(std::shared_ptr<Packet> packet);
    void interceptQueueChanged(int count);
    void packetReleased(std::shared_ptr<Packet> packet);
    void encryptedPacketCaptured(std::shared_ptr<Packet> pkt, uint32_t pid);
    void processResolved(int packetIndex, uint32_t pid, const QString &name);

private:
    void captureLoop();

    HANDLE            m_handle = INVALID_HANDLE_VALUE;
    std::atomic<bool> m_running{false};
    std::atomic<bool> m_paused{false};
    std::atomic<bool> m_interceptMode{false};
    std::atomic<bool> m_sniffMode{true};
    ParserChain       m_parserChain;
    std::atomic<int> *m_sharedCounter = nullptr;
    QMutex            m_handleMutex;
    QString           m_captureFilter = "true";
    QString           m_filterError;
    CaptureFilter     m_appFilter;

    std::deque<InterceptedPacket> m_interceptQueue;
    mutable QMutex    m_interceptQueueMutex;
    CaptureFilter     m_interceptFilter;
    QString           m_interceptFilterError;

    RulesEngine       m_rulesEngine;

    ProcessResolver   m_processResolver;
    uint32_t          m_ownPid = 0;

    uint16_t          m_mitmProxyPort = 0;
    uint16_t          m_mitmAltPortBase = 0;
    int               m_mitmAltPortCount = 0;
    QVector<uint16_t> m_mitmTlsPorts;

    mutable QReadWriteLock m_tlsPortMapLock;
    QHash<uint16_t, int> m_portToTlsConnId;

    struct UnresolvedEntry {
        int packetIndex;
        uint16_t localPort;
        uint8_t proto;
        int attempts;
    };
    std::vector<UnresolvedEntry> m_unresolvedRetries;
    QMutex m_unresolvedMutex;
};
