#pragma once

#include <QString>
#include <cstdint>
#include <cstring>

class SniExtractor {
public:
    static QString extractSni(const char *data, int len)
    {
        if (len < 5) return {};

        uint8_t contentType = static_cast<uint8_t>(data[0]);
        if (contentType != 0x16) return {};

        uint16_t recordLen = read16(data + 3);
        if (5 + recordLen > len) return {};

        int pos = 5;
        int recordEnd = 5 + recordLen;

        if (pos >= recordEnd) return {};
        uint8_t hsType = static_cast<uint8_t>(data[pos]);
        if (hsType != 0x01) return {};
        pos += 1;

        if (pos + 3 > recordEnd) return {};
        uint32_t hsLen = (static_cast<uint8_t>(data[pos]) << 16)
                       | (static_cast<uint8_t>(data[pos + 1]) << 8)
                       |  static_cast<uint8_t>(data[pos + 2]);
        pos += 3;
        if (hsLen > static_cast<uint32_t>(recordEnd - pos))
            hsLen = static_cast<uint32_t>(recordEnd - pos);
        int hsEnd = pos + static_cast<int>(hsLen);
        if (hsEnd > recordEnd) hsEnd = recordEnd;

        if (pos + 34 > hsEnd) return {};
        pos += 34;

        if (pos + 1 > hsEnd) return {};
        uint8_t sessionIdLen = static_cast<uint8_t>(data[pos]);
        if (pos + 1 + sessionIdLen > hsEnd) return {};
        pos += 1 + sessionIdLen;

        if (pos + 2 > hsEnd) return {};
        uint16_t cipherLen = read16(data + pos);
        if (pos + 2 + cipherLen > hsEnd) return {};
        pos += 2 + cipherLen;

        if (pos + 1 > hsEnd) return {};
        uint8_t compLen = static_cast<uint8_t>(data[pos]);
        if (pos + 1 + compLen > hsEnd) return {};
        pos += 1 + compLen;

        if (pos + 2 > hsEnd) return {};
        uint16_t extTotalLen = read16(data + pos);
        pos += 2;
        int extEnd;
        if (extTotalLen > static_cast<uint16_t>(hsEnd - pos))
            extEnd = hsEnd;
        else
            extEnd = pos + extTotalLen;

        while (pos + 4 <= extEnd) {
            uint16_t extType = read16(data + pos);
            uint16_t extLen  = read16(data + pos + 2);
            pos += 4;
            if (pos + extLen > extEnd) break;

            if (extType == 0x0000) {
                return parseSni(data + pos, extLen);
            }
            pos += extLen;
        }

        return {};
    }

private:
    static uint16_t read16(const char *p)
    {
        return (static_cast<uint8_t>(p[0]) << 8)
             |  static_cast<uint8_t>(p[1]);
    }

    static QString parseSni(const char *data, int len)
    {
        if (len < 2) return {};

        uint16_t listLen = read16(data);
        if (2 + listLen > len) return {};

        int pos = 2;
        int listEnd = 2 + listLen;

        while (pos + 3 <= listEnd) {
            uint8_t nameType = static_cast<uint8_t>(data[pos]);
            uint16_t nameLen = read16(data + pos + 1);
            pos += 3;
            if (pos + nameLen > listEnd) break;

            if (nameType == 0x00) {
                return QString::fromUtf8(data + pos, nameLen);
            }
            pos += nameLen;
        }

        return {};
    }
};
