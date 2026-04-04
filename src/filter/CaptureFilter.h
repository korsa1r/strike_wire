#pragma once

#include <QString>
#include <QSet>
#include <QStringList>
#include <vector>
#include "model/Packet.h"

class CaptureFilter {
public:
    bool compile(const QString &expression);
    bool matches(const Packet &pkt) const;
    bool isEmpty() const { return m_groups.empty(); }
    bool isValid() const { return m_valid; }
    QString errorString() const { return m_error; }

    QString toWinDivertFilter() const;
    QStringList protocols() const;

private:
    struct FieldCond {
        enum Field { IpSrc, IpDst, TcpPort, TcpSrcPort, TcpDstPort, UdpPort, UdpSrcPort, UdpDstPort, Process };
        enum Op { Eq, Ne, Lt, Gt, Le, Ge, Contains };
        Field field;
        Op op;
        QString strValue;
        uint16_t intValue = 0;
        bool negated = false;

        bool test(const Packet &pkt) const;
        QString toWinDivert() const;
    private:
        bool comparePort(uint16_t port) const;
    };

    struct FilterGroup {
        QSet<QString> includeProtos;
        QSet<QString> excludeProtos;
        std::vector<FieldCond> fields;

        bool isEmpty() const { return includeProtos.isEmpty() && excludeProtos.isEmpty() && fields.empty(); }
        bool matchesGroup(const Packet &pkt) const;
        QString toWinDivert() const;
    };

    enum class TokType { And, Or, Not, Protocol, Field, Operator, Value, LParen, RParen, Eof };
    struct Tok {
        TokType type = TokType::Eof;
        QString text;
        Tok() = default;
        Tok(TokType t, const QString &s) : type(t), text(s) {}
    };

    std::vector<Tok> tokenize(const QString &expr);

    std::vector<FilterGroup> m_groups;
    QString m_error;
    bool m_valid = false;
};
