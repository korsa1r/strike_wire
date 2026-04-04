#pragma once

#include <QString>
#include <QList>
#include <QPair>
#include <QByteArray>
#include <cstdint>
#include <cstddef>
#include <array>

class HpackDecoder {
public:
    using HeaderList = QList<QPair<QString, QString>>;

    HpackDecoder();

    HeaderList decode(const uint8_t *data, size_t len);

    HeaderList decodeHeaderBlock(const uint8_t *data, size_t len, bool endHeaders);

    void updateDynamicTableSize(uint32_t maxSize);

private:
    struct TableEntry {
        QString name;
        QString value;
        uint32_t size() const { return 32 + name.toUtf8().size() + value.toUtf8().size(); }
    };

    static const TableEntry s_staticTable[62];

    static uint32_t decodeInteger(const uint8_t *&p, const uint8_t *end, uint8_t prefixBits);
    static QString decodeString(const uint8_t *&p, const uint8_t *end);
    static QString huffmanDecode(const uint8_t *data, size_t len);

    const TableEntry &getEntry(uint32_t index) const;
    void addEntry(const QString &name, const QString &value);
    void evict(uint32_t requiredSpace);

    QList<TableEntry> m_dynamicTable;
    uint32_t m_dynamicTableSize = 0;
    uint32_t m_maxDynamicTableSize = 4096;

    struct HuffLookupEntry {
        int16_t symbol;
        int8_t  bits;
    };

    static constexpr int kPrimaryBits = 9;
    static constexpr int kPrimarySize = 1 << kPrimaryBits;

    struct HuffLookupTable {
        std::array<HuffLookupEntry, kPrimarySize> primary;
        bool initialized = false;
    };

    static HuffLookupTable &huffLookup();
    static void buildHuffLookup(HuffLookupTable &table);

    QByteArray m_continuationBuffer;
    bool m_awaitingContinuation = false;
};
