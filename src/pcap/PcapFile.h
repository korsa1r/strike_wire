#pragma once

#include <QString>
#include <vector>
#include <memory>
#include "model/Packet.h"

namespace PcapFile {

bool writeClassicPcap(const QString &path,
                      const std::vector<std::shared_ptr<Packet>> &packets,
                      QString &error);

bool readFile(const QString &path,
              std::vector<std::shared_ptr<Packet>> &packets,
              QString &error);

}
