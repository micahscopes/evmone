// evmone: Fast Ethereum Virtual Machine implementation
// Copyright 2020 The evmone Authors.
// SPDX-License-Identifier: Apache-2.0

#include "baseline_instruction_table.hpp"
#include "instructions_traits.hpp"

namespace evmone::baseline
{
namespace
{
consteval auto build_cost_tables() noexcept
{
    instr::RevisionArray<CostTable> tables{};
    for (auto r = std::to_underlying(Revision::FRONTIER); r <= std::to_underlying(Revision::MAX);
        ++r)
    {
        const auto rev = static_cast<Revision>(r);
        auto& table = tables[rev];
        for (size_t op = 0; op < table.size(); ++op)
        {
            const auto& tr = instr::traits[op];
            const auto since = tr.since;
            table[op] = (since && rev >= *since) ? instr::gas_costs[rev][op] : instr::undefined;
        }
    }
    return tables;
}

constexpr auto COST_TABLES = build_cost_tables();
constexpr auto FRAME_COST_TABLES = [] {
    auto tables = COST_TABLES;
    for (auto& table : tables)
    {
        table[OP_APPROVE] = 0;
        table[OP_TXPARAM] = 2;
        table[OP_FRAMEDATALOAD] = 3;
        table[OP_FRAMEDATACOPY] = 3;
        table[OP_FRAMEPARAM] = 2;
        table[OP_HASCLAIM] = 3;
    }
    return tables;
}();
}  // namespace

const CostTable& get_baseline_cost_table(Revision rev, bool frames) noexcept
{
    return frames ? FRAME_COST_TABLES[rev] : COST_TABLES[rev];
}
}  // namespace evmone::baseline
