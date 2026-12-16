// evmone: Fast Ethereum Virtual Machine implementation
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "frame_proofs.hpp"
#include "state_view.hpp"
#include "transaction.hpp"

namespace evmone::state
{
struct FrameCapacity
{
    uint64_t execution;
    uint64_t state;
    uint64_t blob;
};

struct FrameOutcome
{
    address payer;
    FrameSettlement settlement;
    std::vector<FrameReceipt> receipts;
    std::vector<std::vector<Log>> logs;
    StateDiff diff;
};

/// Execute an unkeyed frame transaction on an isolated state overlay.
/// The caller supplies remaining block capacity and the leanSPHINCS verifier.
[[nodiscard]] std::optional<FrameOutcome> transition_frame_transaction(FrameProfile profile,
    const StateView& initial, const BlockInfo& block, const BlockHashes& hashes,
    FrameCapacity capacity, VM& vm, VMContext& context, bytes_view raw, const VerifySphincs& verify,
    bool verify_only_approval = false);
}  // namespace evmone::state
