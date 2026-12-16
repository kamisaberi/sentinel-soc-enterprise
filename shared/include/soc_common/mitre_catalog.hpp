#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace soc_common {

struct MitreEntry {
    std::string id;
    std::string tactic;
    std::string name;
    std::string domain; // "Enterprise" or "ICS"
};

class MitreCatalog {
public:
    static std::optional<MitreEntry> lookup(std::string_view technique_id);
};

} // namespace soc_common
