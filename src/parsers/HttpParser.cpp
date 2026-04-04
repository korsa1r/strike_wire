#include "HttpParser.h"

static constexpr size_t kMaxRequestLineLen = 8192;
static constexpr int kMaxHeaders = 200;

QString HttpLayer::summary() const {
    return QString("HTTP %1").arg(requestLine);
}

QList<ProtocolField> HttpLayer::fields() const {
    QList<ProtocolField> result;
    result.append({isRequest ? "Request" : "Response", requestLine,
                   m_headerOffset, static_cast<size_t>(requestLine.size()), true, {}});

    if (!httpVersion.isEmpty())
        result.append({"Version", httpVersion, m_headerOffset, 0, false, {}});

    for (const auto &hdr : headers) {
        result.append({hdr.first, hdr.second, m_headerOffset, 0, true, {}});
    }
    return result;
}

bool HttpLayer::applyEdit(int, const QString &, uint8_t *, size_t) {
    return false;
}

static QString extractHttpVersion(const QString &line, bool isResponse) {
    int idx = isResponse ? 0 : line.lastIndexOf(QStringLiteral("HTTP/"));
    if (idx < 0) return {};
    if (!isResponse)
        idx = line.lastIndexOf(QStringLiteral("HTTP/"));
    else
        idx = 0;

    int slash = line.indexOf('/', idx);
    if (slash < 0) return {};
    int end = slash + 1;
    while (end < line.size() && (line[end].isDigit() || line[end] == '.'))
        ++end;
    if (end == slash + 1) return {};
    return line.mid(slash + 1, end - slash - 1);
}

static size_t parseChunkedBody(const char *text, size_t available, size_t headerEnd) {
    size_t pos = headerEnd;
    while (pos < available) {
        size_t lineStart = pos;
        while (pos < available && text[pos] != '\r' && text[pos] != '\n')
            ++pos;
        if (pos >= available) return lineStart;

        int chunkSize = 0;
        for (size_t i = lineStart; i < pos; ++i) {
            char c = text[i];
            int digit = -1;
            if (c >= '0' && c <= '9') digit = c - '0';
            else if (c >= 'a' && c <= 'f') digit = 10 + c - 'a';
            else if (c >= 'A' && c <= 'F') digit = 10 + c - 'A';
            else if (c == ';') break;
            else break;
            chunkSize = (chunkSize << 4) | digit;
            if (chunkSize > 0x7FFFFFFF) return lineStart;
        }

        if (pos < available && text[pos] == '\r') ++pos;
        if (pos < available && text[pos] == '\n') ++pos;

        if (chunkSize == 0) {
            if (pos < available && text[pos] == '\r') ++pos;
            if (pos < available && text[pos] == '\n') ++pos;
            return pos;
        }

        pos += static_cast<size_t>(chunkSize);
        if (pos > available) return available;

        if (pos < available && text[pos] == '\r') ++pos;
        if (pos < available && text[pos] == '\n') ++pos;
    }
    return pos;
}

size_t HttpParser::parse(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    if (offset >= len) return 0;

    size_t available = len - offset;
    if (available < 4) return 0;

    const char *text = reinterpret_cast<const char *>(data + offset);

    bool isRequest = false;
    bool isResponse = false;
    if (available >= 4 && (std::strncmp(text, "GET", 3) == 0 ||
                           std::strncmp(text, "PUT", 3) == 0) && text[3] == ' ') {
        isRequest = true;
    } else if (available >= 5 && (std::strncmp(text, "POST", 4) == 0 ||
                                   std::strncmp(text, "HEAD", 4) == 0 ||
                                   std::strncmp(text, "COPY", 4) == 0 ||
                                   std::strncmp(text, "MOVE", 4) == 0 ||
                                   std::strncmp(text, "LOCK", 4) == 0) && text[4] == ' ') {
        isRequest = true;
    } else if (available >= 5 && std::strncmp(text, "HTTP/", 5) == 0) {
        isResponse = true;
    } else if (available >= 7 && (std::strncmp(text, "DELETE", 6) == 0 ||
                                   std::strncmp(text, "UNLOCK", 6) == 0) && text[6] == ' ') {
        isRequest = true;
    } else if (available >= 6 && (std::strncmp(text, "PATCH", 5) == 0 ||
                                   std::strncmp(text, "TRACE", 5) == 0 ||
                                   std::strncmp(text, "MKCOL", 5) == 0) && text[5] == ' ') {
        isRequest = true;
    } else if (available >= 8 && (std::strncmp(text, "OPTIONS", 7) == 0 ||
                                   std::strncmp(text, "CONNECT", 7) == 0) && text[7] == ' ') {
        isRequest = true;
    } else if (available >= 9 && std::strncmp(text, "PROPFIND", 8) == 0 && text[8] == ' ') {
        isRequest = true;
    } else if (available >= 10 && std::strncmp(text, "PROPPATCH", 9) == 0 && text[9] == ' ') {
        isRequest = true;
    } else {
        return 0;
    }

    if (isRequest) {
        size_t scanLimit = available < kMaxRequestLineLen ? available : kMaxRequestLineLen;
        bool foundVersion = false;
        for (size_t i = 0; i < scanLimit; ++i) {
            if (text[i] == '\r' || text[i] == '\n') break;
            if (i + 5 <= scanLimit && std::strncmp(text + i, "HTTP/", 5) == 0) {
                foundVersion = true;
                break;
            }
        }
        if (!foundVersion) return 0;
    }

    auto layer = std::make_shared<HttpLayer>();
    layer->m_headerOffset = offset;
    layer->isRequest = isRequest;

    size_t pos = 0;
    bool firstLine = true;

    while (pos < available) {
        size_t eol = pos;
        while (eol < available && text[eol] != '\r' && text[eol] != '\n')
            ++eol;

        QString line = QString::fromLatin1(text + pos, static_cast<int>(eol - pos));

        if (firstLine) {
            layer->requestLine = line;
            layer->httpVersion = extractHttpVersion(line, isResponse);
            firstLine = false;
        } else if (!line.isEmpty()) {
            if ((text[pos] == ' ' || text[pos] == '\t') && !layer->headers.isEmpty()) {
                layer->headers.last().second += ' ' + line.trimmed();
            } else if (layer->headers.size() < kMaxHeaders) {
                int colonIdx = line.indexOf(':');
                if (colonIdx > 0) {
                    QString key = line.left(colonIdx).trimmed();
                    QString val = line.mid(colonIdx + 1).trimmed();
                    layer->headers.append({key, val});
                }
            }
        } else {
            if (eol < available && text[eol] == '\r') ++eol;
            if (eol < available && text[eol] == '\n') ++eol;
            pos = eol;
            break;
        }

        if (eol < available && text[eol] == '\r') ++eol;
        if (eol < available && text[eol] == '\n') ++eol;

        if (eol == pos) break;
        pos = eol;
    }

    size_t headerEnd = pos;

    bool chunkedFound = false;

    for (const auto &hdr : layer->headers) {
        if (hdr.first.compare("Transfer-Encoding", Qt::CaseInsensitive) == 0 &&
            hdr.second.contains("chunked", Qt::CaseInsensitive)) {
            chunkedFound = true;
            break;
        }
    }

    if (chunkedFound) {
        layer->isChunked = true;
        pos = parseChunkedBody(text, available, headerEnd);
    } else {
        for (const auto &hdr : layer->headers) {
            if (hdr.first.compare("Content-Length", Qt::CaseInsensitive) == 0) {
                bool ok;
                qulonglong contentLen = hdr.second.toULongLong(&ok);
                if (ok && contentLen > 0) {
                    layer->contentLength = contentLen;
                    qulonglong remaining = static_cast<qulonglong>(available - headerEnd);
                    qulonglong bodyLen = contentLen < remaining ? contentLen : remaining;
                    size_t bodyEnd = headerEnd + static_cast<size_t>(bodyLen);
                    pos = bodyEnd;
                }
                break;
            }
        }
    }

    layer->m_headerLength = pos;
    packet.protocol = QStringLiteral("HTTP");
    packet.protocolFlags |= Packet::kProtoHTTP;
    packet.layers.push_back(layer);
    return 0;
}
