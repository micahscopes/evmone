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

struct FrameFees
{
    intx::uint256 escrow;
    intx::uint256 gas_price;
};

struct FrameSettlement
{
    intx::uint256 gas_used;
    intx::uint256 block_execution_gas;
    intx::uint256 state_gas;
    intx::uint256 burned;
    intx::uint256 priority_fee;
    intx::uint256 payer_refund;
};

struct FrameBudget
{
    intx::uint256 execution_limit;
    intx::uint256 calldata_floor;
    intx::uint256 state_limit;
    intx::uint256 max_fee;
    intx::uint256 priority_fee_per_gas;
    size_t blob_count = 0;
    intx::uint256 intrinsic = 0;

    /// Usage is summed over final frame receipts, excluding the intrinsic charge.
    [[nodiscard]] std::optional<FrameSettlement> settle(const BlockInfo& block,
        intx::uint256 execution_used, intx::uint256 state_used, intx::uint256 refund_counter) const;

    /// Return the maximum payment for the block or no value if the cap is insufficient.
    [[nodiscard]] std::optional<FrameFees> fees(const BlockInfo& block) const;
};

/// Decode an unkeyed envelope and apply the selected claim pricing rules.
[[nodiscard]] std::optional<FrameBudget> frame_budget(
    evmc::bytes_view transaction, ClaimEncoding encoding);

struct FrameValidation
{
    evmc::address sender;
    FrameBudget budget;
    evmc::bytes32 transaction_hash;
};

/// Validate an unkeyed type-6 envelope without executing any frame.
[[nodiscard]] std::optional<FrameValidation> validate_frame_transaction(
    evmc::bytes_view transaction, ClaimEncoding encoding, bool verify_only_approval = false);

enum class FrameProfile
{
    bogota,
    variable,
    wide
};

struct FrameProofs
{
    FrameProofs() = default;
    FrameProofs(const FrameProofs&) = delete;
    FrameProofs(FrameProofs&&) = default;
    FrameBudget budget{};
    evmc::bytes preimage;
    std::array<uint8_t, 40> digest{};
    VerifiedClaims claims{ClaimEncoding::variable};
    evmc::address sender;
    uint64_t chain_id = 0;
    std::vector<evmc::bytes32> blob_hashes;
    uint64_t nonce = 0;
    std::vector<FrameInfo> frames;
    std::vector<evmc::bytes> inputs;
};

using VerifySphincs = std::function<bool(evmc::bytes_view, evmc::bytes_view, evmc::bytes_view)>;

/// Compute the signing digest without checking proofs or admitting nonce keys.
[[nodiscard]] std::optional<std::array<uint8_t, 40>> wide_signing_hash(
    evmc::bytes_view transaction);

/// Admission runs on decoded, unverified metadata before any signature work.
using FrameAdmission = std::function<bool(const FrameProofs&)>;

using VerifyContract = std::function<bool(const FrameInfo&, evmc::bytes_view)>;

/// Resolve supported protocol and contract proofs for the selected profile.
/// Frame metadata views refer to inputs in the result. Admission and settlement
/// remain the caller's responsibility.
[[nodiscard]] std::optional<FrameProofs> resolve_frame_proofs(FrameProfile profile,
    evmc::bytes_view transaction, const VerifySphincs& verify, const FrameAdmission& admit = {},
    const VerifyContract& contract = {});
}  // namespace evmone::state
