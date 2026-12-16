// evmone: Fast Ethereum Virtual Machine implementation
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <evmone/frames.hpp>
#include <intx/intx.hpp>
#include <functional>
#include <vector>

namespace evmone::state
{
struct BlockInfo;

struct FrameBudget
{
    intx::uint256 execution_limit;
    intx::uint256 calldata_floor;
    intx::uint256 state_limit;
    intx::uint256 max_fee;
    intx::uint256 priority_fee_per_gas;
    size_t blob_count = 0;

    /// Return the maximum payment for the block or no value if the cap is insufficient.
    [[nodiscard]] std::optional<intx::uint256> escrow(const BlockInfo& block) const;
};

struct WideProofs
{
    WideProofs() = default;
    WideProofs(const WideProofs&) = delete;
    WideProofs(WideProofs&&) = default;
    FrameBudget budget{};
    evmc::bytes preimage;
    std::array<uint8_t, 40> digest{};
    VerifiedClaims claims{ClaimEncoding::variable};
    evmc::address sender;
    uint64_t nonce = 0;
    std::vector<FrameInfo> frames;
    std::vector<evmc::bytes> inputs;
};

using VerifySphincs = std::function<bool(evmc::bytes_view, evmc::bytes_view, evmc::bytes_view)>;

/// Compute the signing digest without checking proofs or admitting nonce keys.
[[nodiscard]] std::optional<std::array<uint8_t, 40>> wide_signing_hash(
    evmc::bytes_view transaction);

/// Resolve the two protocol proof types in the unkeyed wide-signing envelope.
/// Frame metadata views refer to inputs in the result. Admission and settlement
/// remain the caller's responsibility.
[[nodiscard]] std::optional<WideProofs> resolve_wide_proofs(
    evmc::bytes_view transaction, const VerifySphincs& verify);
}  // namespace evmone::state
