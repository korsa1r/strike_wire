#include "FtpParser.h"
#include <cstring>
#include <QSet>

static const QSet<QString> kFtpVerbs = {
    "USER", "PASS", "ACCT", "CWD",  "CDUP", "SMNT", "QUIT", "REIN",
    "PORT", "PASV", "TYPE", "STRU", "MODE", "RETR", "STOR", "STOU",
    "APPE", "ALLO", "REST", "RNFR", "RNTO", "ABOR", "DELE", "RMD",
    "MKD",  "PWD",  "LIST", "NLST", "SITE", "SYST", "STAT", "HELP",
    "NOOP", "FEAT", "OPTS", "AUTH", "PBSZ", "PROT", "EPRT", "EPSV",
};

QString FtpLayer::summary() const {
    if (isResponse)
        return QString("FTP %1 %2").arg(responseCode).arg(responseText.left(40));
    return QString("FTP %1 %2").arg(command, argument.left(40));
}

QList<ProtocolField> FtpLayer::fields() const {
    QList<ProtocolField> result;
    if (isResponse) {
        result.append({"Response Code", QString::number(responseCode),
                       m_headerOffset, static_cast<size_t>(3), true, {}});
        result.append({"Response Text", responseText,
                       m_headerOffset, 0, true, {}});
    } else {
        result.append({"Command", command,
                       m_headerOffset, static_cast<size_t>(command.size()), true, {}});
        result.append({"Argument", argument,
                       m_headerOffset, 0, true, {}});
    }
    return result;
}

bool FtpLayer::applyEdit(int, const QString &, uint8_t *, size_t) {
    return false;
}

size_t FtpParser::parse(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    if (offset >= len) return 0;

    size_t available = len - offset;
    if (available < 4) return 0;

    const char *text = reinterpret_cast<const char *>(data + offset);

    size_t lineEnd = 0;
    while (lineEnd < available && text[lineEnd] != '\r' && text[lineEnd] != '\n')
        ++lineEnd;
    if (lineEnd < 3) return 0;

    auto layer = std::make_shared<FtpLayer>();
    layer->m_headerOffset = offset;

    if (text[0] >= '0' && text[0] <= '9' &&
        text[1] >= '0' && text[1] <= '9' &&
        text[2] >= '0' && text[2] <= '9' &&
        lineEnd > 3 && (text[3] == ' ' || text[3] == '-')) {

        layer->isResponse = true;
        layer->responseCode = static_cast<uint16_t>(
            (text[0] - '0') * 100 + (text[1] - '0') * 10 + (text[2] - '0'));
        layer->responseText = QString::fromLatin1(text + 4, static_cast<int>(lineEnd - 4)).trimmed();

        if (text[3] == '-') {
            size_t scanPos = lineEnd;
            if (scanPos < available && text[scanPos] == '\r') ++scanPos;
            if (scanPos < available && text[scanPos] == '\n') ++scanPos;

            while (scanPos < available) {
                size_t nextLineEnd = scanPos;
                while (nextLineEnd < available && text[nextLineEnd] != '\r' && text[nextLineEnd] != '\n')
                    ++nextLineEnd;

                QString nextLine = QString::fromLatin1(text + scanPos, static_cast<int>(nextLineEnd - scanPos));
                layer->responseText += '\n' + nextLine.trimmed();

                bool isFinal = (nextLineEnd - scanPos >= 4 &&
                    text[scanPos] == text[0] &&
                    text[scanPos + 1] == text[1] &&
                    text[scanPos + 2] == text[2] &&
                    text[scanPos + 3] == ' ');

                lineEnd = nextLineEnd;

                size_t nextStart = nextLineEnd;
                if (nextStart < available && text[nextStart] == '\r') ++nextStart;
                if (nextStart < available && text[nextStart] == '\n') ++nextStart;
                scanPos = nextStart;

                if (isFinal) break;
            }
        }
    } else {
        size_t verbEnd = 0;
        while (verbEnd < lineEnd && text[verbEnd] != ' ' && text[verbEnd] != '\r' && text[verbEnd] != '\n')
            ++verbEnd;

        QString verb = QString::fromLatin1(text, static_cast<int>(verbEnd)).toUpper();
        if (!kFtpVerbs.contains(verb))
            return 0;

        layer->isResponse = false;
        layer->command = verb;
        if (verbEnd < lineEnd && text[verbEnd] == ' ')
            layer->argument = QString::fromLatin1(text + verbEnd + 1,
                                                   static_cast<int>(lineEnd - verbEnd - 1)).trimmed();
    }

    size_t consumed = lineEnd;
    if (consumed < available && text[consumed] == '\r') ++consumed;
    if (consumed < available && text[consumed] == '\n') ++consumed;

    layer->m_headerLength = consumed;
    packet.protocol = QStringLiteral("FTP");
    packet.protocolFlags |= Packet::kProtoFTP;
    packet.layers.push_back(layer);
    return 0;
}
