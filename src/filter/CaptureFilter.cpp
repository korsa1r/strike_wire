#include "CaptureFilter.h"
#include "model/Packet.h"
#include <QHash>
#include <QHostAddress>
#include <QSet>

static const QHash<QString, uint16_t> kProtoFlags = {
    {"TCP",       Packet::kProtoTCP},
    {"UDP",       Packet::kProtoUDP},
    {"DNS",       Packet::kProtoDNS},
    {"HTTP",      Packet::kProtoHTTP},
    {"ICMP",      Packet::kProtoICMP},
    {"ICMPv6",    Packet::kProtoICMPv6},
    {"IPv4",      Packet::kProtoIPv4},
    {"IPv6",      Packet::kProtoIPv6},
    {"TLS",       Packet::kProtoTLS},
    {"HTTPS",     Packet::kProtoTLS},
    {"DHCP",      Packet::kProtoDHCP},
    {"FTP",       Packet::kProtoFTP},
    {"SMTP",      Packet::kProtoSMTP},
    {"WebSocket", Packet::kProtoWebSocket},
    {"SSH",       Packet::kProtoSSH},
};

static const QHash<QString, QString> kProtoDisplayNames = {
    {"tcp",       "TCP"},         {"udp",       "UDP"},
    {"dns",       "DNS"},         {"http",      "HTTP"},
    {"icmp",      "ICMP"},        {"icmpv6",    "ICMPv6"},
    {"ipv4",      "IPv4"},        {"ipv6",      "IPv6"},
    {"dhcp",      "DHCP"},        {"ftp",       "FTP"},
    {"smtp",      "SMTP"},        {"websocket", "WebSocket"},
    {"tls",       "TLS"},         {"https",     "HTTPS"},
    {"ssh",       "SSH"},
};

static const QSet<QString> kFieldNames = {
    "ip.src", "ip.dst",
    "tcp.port", "tcp.srcport", "tcp.dstport",
    "udp.port", "udp.srcport", "udp.dstport",
    "process",
};

static const QHash<QString, QString> kProtoWinDivert = {
    {"TCP",       "tcp"},
    {"UDP",       "udp"},
    {"ICMP",      "icmp"},
    {"ICMPv6",    "icmpv6"},
    {"IPv4",      "ip"},
    {"IPv6",      "ipv6"},
    {"DNS",       "(udp.SrcPort == 53 or udp.DstPort == 53 or tcp.SrcPort == 53 or tcp.DstPort == 53)"},
    {"HTTP",      "(tcp.SrcPort == 80 or tcp.DstPort == 80 or tcp.SrcPort == 8080 or tcp.DstPort == 8080)"},
    {"HTTPS",     "(tcp.SrcPort == 443 or tcp.DstPort == 443)"},
    {"TLS",       "(tcp.SrcPort == 443 or tcp.DstPort == 443 or tcp.SrcPort == 8443 or tcp.DstPort == 8443)"},
    {"DHCP",      "(udp.SrcPort == 67 or udp.DstPort == 67 or udp.SrcPort == 68 or udp.DstPort == 68)"},
    {"FTP",       "(tcp.SrcPort == 21 or tcp.DstPort == 21)"},
    {"SMTP",      "(tcp.SrcPort == 25 or tcp.DstPort == 25 or tcp.SrcPort == 465 or tcp.DstPort == 465 or tcp.SrcPort == 587 or tcp.DstPort == 587)"},
    {"WebSocket", "(tcp.SrcPort == 80 or tcp.DstPort == 80 or tcp.SrcPort == 443 or tcp.DstPort == 443)"},
    {"SSH",       "(tcp.SrcPort == 22 or tcp.DstPort == 22)"},
};


bool CaptureFilter::FieldCond::comparePort(uint16_t port) const {
    switch (op) {
        case Eq: return port == intValue;
        case Ne: return port != intValue;
        case Lt: return port < intValue;
        case Gt: return port > intValue;
        case Le: return port <= intValue;
        case Ge: return port >= intValue;
        default: return false;
    }
}

bool CaptureFilter::FieldCond::test(const Packet &pkt) const {
    bool result = false;
    switch (field) {
        case IpSrc:
            if (op == Eq) result = (pkt.srcIp == strValue);
            else if (op == Ne) result = (pkt.srcIp != strValue);
            break;
        case IpDst:
            if (op == Eq) result = (pkt.dstIp == strValue);
            else if (op == Ne) result = (pkt.dstIp != strValue);
            break;
        case TcpPort:
            if (pkt.protocolFlags & Packet::kProtoTCP)
                result = comparePort(pkt.srcPort) || comparePort(pkt.dstPort);
            break;
        case TcpSrcPort:
            if (pkt.protocolFlags & Packet::kProtoTCP)
                result = comparePort(pkt.srcPort);
            break;
        case TcpDstPort:
            if (pkt.protocolFlags & Packet::kProtoTCP)
                result = comparePort(pkt.dstPort);
            break;
        case UdpPort:
            if (pkt.protocolFlags & Packet::kProtoUDP)
                result = comparePort(pkt.srcPort) || comparePort(pkt.dstPort);
            break;
        case UdpSrcPort:
            if (pkt.protocolFlags & Packet::kProtoUDP)
                result = comparePort(pkt.srcPort);
            break;
        case UdpDstPort:
            if (pkt.protocolFlags & Packet::kProtoUDP)
                result = comparePort(pkt.dstPort);
            break;
        case Process:
            if (op == Contains)
                result = pkt.processName.contains(strValue, Qt::CaseInsensitive);
            else if (op == Eq)
                result = (pkt.processName.compare(strValue, Qt::CaseInsensitive) == 0);
            else if (op == Ne)
                result = (pkt.processName.compare(strValue, Qt::CaseInsensitive) != 0);
            break;
    }
    return negated ? !result : result;
}

QString CaptureFilter::FieldCond::toWinDivert() const {
    if (field == Process) return QString();

    static const QHash<int, QString> opStr = {
        {Eq, "=="}, {Ne, "!="}, {Lt, "<"}, {Gt, ">"}, {Le, "<="}, {Ge, ">="},
    };
    QString os = opStr.value(static_cast<int>(op));
    QString neg = negated ? "not " : "";

    if (field == TcpPort)
        return neg + "(tcp.SrcPort " + os + " " + strValue + " or tcp.DstPort " + os + " " + strValue + ")";
    if (field == UdpPort)
        return neg + "(udp.SrcPort " + os + " " + strValue + " or udp.DstPort " + os + " " + strValue + ")";

    static const QHash<int, QString> wdField = {
        {IpSrc,      "ip.SrcAddr"},  {IpDst,      "ip.DstAddr"},
        {TcpSrcPort, "tcp.SrcPort"}, {TcpDstPort, "tcp.DstPort"},
        {UdpSrcPort, "udp.SrcPort"}, {UdpDstPort, "udp.DstPort"},
    };
    auto it = wdField.find(static_cast<int>(field));
    if (it == wdField.end()) return QString();
    return neg + *it + " " + os + " " + strValue;
}


bool CaptureFilter::FilterGroup::matchesGroup(const Packet &pkt) const {
    for (const auto &proto : excludeProtos) {
        if (pkt.protocol == proto)
            return false;
        auto it = kProtoFlags.find(proto);
        if (it != kProtoFlags.end() && (pkt.protocolFlags & it.value()))
            return false;
    }

    if (!includeProtos.isEmpty()) {
        bool matched = includeProtos.contains(pkt.protocol);
        if (!matched) {
            for (const auto &proto : includeProtos) {
                auto it = kProtoFlags.find(proto);
                if (it != kProtoFlags.end() && (pkt.protocolFlags & it.value())) {
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) return false;
    }

    for (const auto &f : fields) {
        if (!f.test(pkt))
            return false;
    }

    return true;
}

QString CaptureFilter::FilterGroup::toWinDivert() const {
    QStringList parts;

    if (!includeProtos.isEmpty()) {
        QStringList pp;
        for (const auto &p : includeProtos) {
            auto it = kProtoWinDivert.find(p);
            if (it != kProtoWinDivert.end()) pp << *it;
        }
        if (!pp.isEmpty())
            parts << (pp.size() == 1 ? pp.first() : "(" + pp.join(" or ") + ")");
    }

    for (const auto &p : excludeProtos) {
        auto it = kProtoWinDivert.find(p);
        if (it != kProtoWinDivert.end())
            parts << "not " + *it;
    }

    for (const auto &f : fields) {
        QString s = f.toWinDivert();
        if (!s.isEmpty()) parts << s;
    }

    if (parts.isEmpty()) return QStringLiteral("true");
    return parts.join(" and ");
}


std::vector<CaptureFilter::Tok> CaptureFilter::tokenize(const QString &expr) {
    std::vector<Tok> tokens;
    int i = 0, len = expr.length();

    while (i < len) {
        if (expr[i].isSpace()) { ++i; continue; }

        if (i + 1 < len && expr[i] == '=' && expr[i+1] == '=') { tokens.emplace_back(TokType::Operator, QStringLiteral("==")); i += 2; continue; }
        if (i + 1 < len && expr[i] == '!' && expr[i+1] == '=') { tokens.emplace_back(TokType::Operator, QStringLiteral("!=")); i += 2; continue; }
        if (i + 1 < len && expr[i] == '<' && expr[i+1] == '=') { tokens.emplace_back(TokType::Operator, QStringLiteral("<=")); i += 2; continue; }
        if (i + 1 < len && expr[i] == '>' && expr[i+1] == '=') { tokens.emplace_back(TokType::Operator, QStringLiteral(">=")); i += 2; continue; }
        if (expr[i] == '<') { tokens.emplace_back(TokType::Operator, QStringLiteral("<")); ++i; continue; }
        if (expr[i] == '>') { tokens.emplace_back(TokType::Operator, QStringLiteral(">")); ++i; continue; }

        if (expr[i] == '(') { tokens.emplace_back(TokType::LParen, QStringLiteral("(")); ++i; continue; }
        if (expr[i] == ')') { tokens.emplace_back(TokType::RParen, QStringLiteral(")")); ++i; continue; }

        if (expr[i] == '"' || expr[i] == '\'') {
            QChar quote = expr[i]; ++i;
            QString value;
            while (i < len && expr[i] != quote) {
                if (expr[i] == '\\' && i + 1 < len) ++i;
                value += expr[i]; ++i;
            }
            if (i >= len) {
                m_error = QStringLiteral("Unclosed quote in filter expression");
                return {};
            }
            tokens.emplace_back(TokType::Value, value);
            ++i;
            continue;
        }

        if (expr[i].isLetterOrNumber() || expr[i] == '.' || expr[i] == ':' || expr[i] == '_') {
            int start = i;
            while (i < len && (expr[i].isLetterOrNumber() || expr[i] == '.' || expr[i] == ':' || expr[i] == '_'))
                ++i;
            QString word = expr.mid(start, i - start).toLower();

            if (word == QLatin1String("and"))      { tokens.emplace_back(TokType::And, word); continue; }
            if (word == QLatin1String("or"))        { tokens.emplace_back(TokType::Or, word); continue; }
            if (word == QLatin1String("not"))       { tokens.emplace_back(TokType::Not, word); continue; }
            if (word == QLatin1String("contains"))  { tokens.emplace_back(TokType::Operator, word); continue; }

            if (kProtoDisplayNames.contains(word)) { tokens.emplace_back(TokType::Protocol, word); continue; }
            if (kFieldNames.contains(word))        { tokens.emplace_back(TokType::Field, word); continue; }

            tokens.emplace_back(TokType::Value, word);
            continue;
        }

        ++i;
    }

    tokens.emplace_back(TokType::Eof, QString());
    return tokens;
}


bool CaptureFilter::compile(const QString &expression) {
    m_groups.clear();
    m_error.clear();
    m_valid = false;

    QString expr = expression.trimmed();
    if (expr.isEmpty()) {
        m_valid = true;
        return true;
    }

    auto tokens = tokenize(expr);

    size_t pos = 0;

    auto mergeGroups = [](const FilterGroup &a, const FilterGroup &b) -> FilterGroup {
        FilterGroup merged;
        merged.includeProtos = a.includeProtos | b.includeProtos;
        merged.excludeProtos = a.excludeProtos | b.excludeProtos;
        merged.fields = a.fields;
        merged.fields.insert(merged.fields.end(), b.fields.begin(), b.fields.end());
        return merged;
    };

    auto distribute = [&](const std::vector<FilterGroup> &left,
                          const std::vector<FilterGroup> &right) -> std::vector<FilterGroup> {
        std::vector<FilterGroup> result;
        for (const auto &l : left)
            for (const auto &r : right)
                result.push_back(mergeGroups(l, r));
        return result;
    };

    std::function<std::vector<FilterGroup>()> parseExpression;
    std::function<std::vector<FilterGroup>()> parseTerm;
    std::function<std::vector<FilterGroup>()> parseFactor;

    parseFactor = [&]() -> std::vector<FilterGroup> {
        if (pos < tokens.size() && tokens[pos].type == TokType::LParen) {
            ++pos;
            auto result = parseExpression();
            if (result.empty()) return {};
            if (pos >= tokens.size() || tokens[pos].type != TokType::RParen) {
                m_error = QStringLiteral("Unmatched '(' — expected ')'");
                return {};
            }
            ++pos;
            return result;
        }

        bool negated = false;
        if (pos < tokens.size() && tokens[pos].type == TokType::Not) {
            negated = true;
            ++pos;
            if (pos >= tokens.size() || tokens[pos].type == TokType::Eof) {
                m_error = QStringLiteral("Expected term after 'not'");
                return {};
            }

            if (tokens[pos].type == TokType::LParen) {
                ++pos;
                auto inner = parseExpression();
                if (inner.empty()) return {};
                if (pos >= tokens.size() || tokens[pos].type != TokType::RParen) {
                    m_error = QStringLiteral("Unmatched '(' — expected ')'");
                    return {};
                }
                ++pos;
                for (auto &g : inner) {
                    auto oldInclude = g.includeProtos;
                    g.includeProtos = g.excludeProtos;
                    g.excludeProtos = oldInclude;
                    for (auto &f : g.fields)
                        f.negated = !f.negated;
                }
                return inner;
            }
        }

        FilterGroup group;

        if (pos < tokens.size() && tokens[pos].type == TokType::Protocol) {
            QString display = kProtoDisplayNames.value(tokens[pos].text);
            if (negated) group.excludeProtos.insert(display);
            else         group.includeProtos.insert(display);
            ++pos;
            return {group};
        }

        if (pos < tokens.size() && tokens[pos].type == TokType::Field) {
            QString fieldName = tokens[pos].text;
            ++pos;

            if (pos >= tokens.size() || tokens[pos].type != TokType::Operator) {
                m_error = QString("Expected operator after '%1'").arg(fieldName);
                return {};
            }
            QString opStr = tokens[pos].text;
            ++pos;

            if (pos >= tokens.size() || tokens[pos].type != TokType::Value) {
                m_error = QString("Expected value after '%1'").arg(opStr);
                return {};
            }
            QString value = tokens[pos].text;
            ++pos;

            static const QHash<QString, FieldCond::Field> fMap = {
                {"ip.src",      FieldCond::IpSrc},      {"ip.dst",      FieldCond::IpDst},
                {"tcp.port",    FieldCond::TcpPort},    {"tcp.srcport", FieldCond::TcpSrcPort},
                {"tcp.dstport", FieldCond::TcpDstPort}, {"udp.port",    FieldCond::UdpPort},
                {"udp.srcport", FieldCond::UdpSrcPort}, {"udp.dstport", FieldCond::UdpDstPort},
                {"process",     FieldCond::Process},
            };
            auto fit = fMap.find(fieldName);
            if (fit == fMap.end()) {
                m_error = QString("Unknown field: %1").arg(fieldName);
                return {};
            }

            FieldCond::Op op;
            if (opStr == QLatin1String("contains")) {
                if (*fit != FieldCond::Process) {
                    m_error = QStringLiteral("'contains' only supported for 'process'");
                    return {};
                }
                op = FieldCond::Contains;
            } else {
                static const QHash<QString, FieldCond::Op> oMap = {
                    {"==", FieldCond::Eq}, {"!=", FieldCond::Ne},
                    {"<",  FieldCond::Lt}, {">",  FieldCond::Gt},
                    {"<=", FieldCond::Le}, {">=", FieldCond::Ge},
                };
                auto oit = oMap.find(opStr);
                if (oit == oMap.end()) {
                    m_error = QString("Unknown operator: %1").arg(opStr);
                    return {};
                }
                op = *oit;
            }

            if ((*fit == FieldCond::IpSrc || *fit == FieldCond::IpDst)
                && op != FieldCond::Eq && op != FieldCond::Ne) {
                m_error = QStringLiteral("IP fields only support '==' and '!=' operators");
                return {};
            }

            FieldCond fc;
            fc.field = *fit;
            fc.op = op;
            fc.strValue = value;
            fc.negated = negated;

            if (*fit == FieldCond::IpSrc || *fit == FieldCond::IpDst) {
                QHostAddress addr;
                if (!addr.setAddress(value)) {
                    m_error = QString("Invalid IP address: %1").arg(value);
                    return {};
                }
                fc.strValue = addr.toString();
            }

            bool isPort = (*fit != FieldCond::IpSrc && *fit != FieldCond::IpDst && *fit != FieldCond::Process);
            if (isPort) {
                bool ok = false;
                fc.intValue = value.toUShort(&ok);
                if (!ok) {
                    m_error = QString("Invalid port number: %1").arg(value);
                    return {};
                }
            }
            group.fields.push_back(fc);
            return {group};
        }

        if (pos < tokens.size() && tokens[pos].type != TokType::Eof)
            m_error = QString("Unexpected token: '%1'").arg(tokens[pos].text);
        else
            m_error = QStringLiteral("Unexpected end of expression");
        return {};
    };

    parseTerm = [&]() -> std::vector<FilterGroup> {
        auto result = parseFactor();
        if (result.empty()) return {};

        while (pos < tokens.size() && tokens[pos].type == TokType::And) {
            ++pos;
            auto right = parseFactor();
            if (right.empty()) return {};
            result = distribute(result, right);
        }
        return result;
    };

    parseExpression = [&]() -> std::vector<FilterGroup> {
        auto result = parseTerm();
        if (result.empty()) return {};

        while (pos < tokens.size() && tokens[pos].type == TokType::Or) {
            ++pos;
            auto right = parseTerm();
            if (right.empty()) return {};
            result.insert(result.end(), right.begin(), right.end());
        }
        return result;
    };

    auto result = parseExpression();
    if (result.empty()) return false;

    if (pos < tokens.size() && tokens[pos].type != TokType::Eof) {
        if (tokens[pos].type == TokType::RParen)
            m_error = QStringLiteral("Unmatched ')' — no matching '('");
        else
            m_error = QString("Expected 'and', 'or', or end, got: '%1'").arg(tokens[pos].text);
        return false;
    }

    m_groups = std::move(result);
    m_valid = true;
    return true;
}


bool CaptureFilter::matches(const Packet &pkt) const {
    if (isEmpty()) return true;

    for (const auto &group : m_groups) {
        if (group.matchesGroup(pkt))
            return true;
    }

    return false;
}


QString CaptureFilter::toWinDivertFilter() const {
    if (isEmpty()) return QStringLiteral("true");

    QStringList groupParts;
    for (const auto &group : m_groups) {
        QString part = group.toWinDivert();
        if (part != QLatin1String("true"))
            groupParts << part;
    }

    if (groupParts.isEmpty()) return QStringLiteral("true");
    if (groupParts.size() == 1) return groupParts.first();
    return "(" + groupParts.join(") or (") + ")";
}


QStringList CaptureFilter::protocols() const {
    QSet<QString> all;
    for (const auto &group : m_groups)
        all.unite(group.includeProtos);
    return QStringList(all.begin(), all.end());
}
