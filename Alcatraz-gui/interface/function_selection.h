#pragma once
#include "../../Alcatraz/pdbparser/pdbparser.h"
#include <algorithm>

namespace inter {
inline auto find_function(std::vector<pdbparser::sym_func>& functions, int id) {
    return std::find_if(functions.begin(), functions.end(),
                        [id](const auto& function) { return function.id == id; });
}
inline bool add_function(std::vector<pdbparser::sym_func>& available,
                         std::vector<pdbparser::sym_func>& selected, int id) {
    const auto function = find_function(available, id);
    if (function == available.end() || find_function(selected, id) != selected.end())
        return false;
    selected.push_back(*function);
    available.erase(function);
    return true;
}
}
