#pragma once

#include <QObject>
#include <QMutex>
#include <QHash>
#include <QVector>
#include <atomic>
#include <chrono>
#include <cstdint>

#include <windivert.h>

class TlsRedirector : public QObject {
    Q_OBJECT
public:
    explicit TlsRedirector(QObject *parent = nullptr);
    ~TlsRedirector() override;

    bool start(uint16_t proxyPort, const QVector<uint16_t> &tlsPorts = {443, 8443});
    void stop();
    bool isRunning() const { return m_running.load(); }

    uint16_t altPortBase() const { return m_altPortBase; }
    uint16_t altPortForOriginal(uint16_t origPort) const;
    uint16_t originalPortForClient(uint16_t clientSrcPort) const;

    void removePortMapping(uint16_t clientPort);

public slots:
    void redirectLoop();

signals:
    void redirectError(const QString &error);

private:
    struct PortMapping {
        uint16_t origPort;
        std::chrono::steady_clock::time_point created;
    };

    void sweepStaleMappings();

    HANDLE            m_handle = INVALID_HANDLE_VALUE;
    QMutex            m_handleMutex;
    std::atomic<bool> m_running{false};
    uint16_t          m_proxyPort = 0;
    uint16_t          m_altPortBase = 0;
    QVector<uint16_t> m_tlsPorts;

    mutable QMutex    m_portMapMutex;
    QHash<uint16_t, PortMapping> m_clientPortToOrigPort;
    std::chrono::steady_clock::time_point m_lastSweep;
};
