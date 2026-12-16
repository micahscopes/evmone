// evmone: Fast Ethereum Virtual Machine implementation
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <evmc/evmc.hpp>
#include <evmone/evmone.hpp>
#include <algorithm>
#include <array>
#include <map>
#include <optional>
#include <set>
#include <span>

namespace evmone
{
/// Claim operand encodings for EIP-8141 and its variable-claim draft (#12930).
enum class ClaimEncoding
{
    fixed,
    variable,
};

/// A host-populated index of resolved claims from successfully verified proof frames.
class VerifiedClaims
{
    using Claim = evmc::bytes;
    ClaimEncoding m_encoding;
    std::map<evmc::address, std::set<Claim, std::less<>>> m_claims;

public:
    explicit VerifiedClaims(ClaimEncoding encoding) noexcept : m_encoding{encoding} {}

    [[nodiscard]] ClaimEncoding encoding() const noexcept { return m_encoding; }

    /// Record a resolved claim. Returns false for an invalid claim encoding.
    /// The caller must verify the proof before adding its claim.
    [[nodiscard]] bool insert(const evmc::address& verifier, evmc::bytes_view claim)
    {
        if (m_encoding == ClaimEncoding::fixed)
        {
            if (claim.size() != 64)
                return false;
        }
        else
        {
            if (claim.size() < 66 || claim.size() > 130 || claim[0] < 32 || claim[0] > 64 ||
                claim[1] < 32 || claim[1] > 64 || claim.size() != 2u + claim[0] + claim[1])
                return false;
            const auto key = claim.substr(2, claim[0]);
            if (std::ranges::all_of(key, [](uint8_t b) { return b == 0; }))
                return false;
        }
        m_claims[verifier].emplace(claim);
        return true;
    }

    [[nodiscard]] bool contains(
        const evmc::address& verifier, evmc::bytes_view claim) const noexcept
    {
        const auto it = m_claims.find(verifier);
        return it != m_claims.end() && it->second.contains(claim);
    }
};

enum class FrameMode : uint8_t
{
    default_call = 0,
    verify = 1,
    sender = 2,
    proof = 3,
};

struct FrameReceipt
{
    uint8_t status;
    uint64_t execution_gas_used;
    uint64_t state_gas_used;
};

struct FrameInfo
{
    evmc::address target{};
    uint64_t execution_gas_limit = 0;
    uint64_t state_gas_limit = 0;
    FrameMode mode = FrameMode::default_call;
    uint8_t flags = 0;
    evmc::bytes32 value{};
    evmc::bytes_view data;

    /// Only the length of proof data is visible to frame bytecode.
    uint64_t proof_data_size = 0;
    std::optional<FrameReceipt> receipt;
};

/// Transaction-scoped approval effects. A host journals these with its account writes.
struct FrameApprovalHost
{
    /// Journal a new slot or its restoration. Return true if a previous
    /// receipt was credited instead of the current frame's reservoir.
    virtual bool account_frame_storage(const evmc::address& addr, const evmc::bytes32& key,
        uint64_t frame_index, bool restored) noexcept = 0;

    /// Apply a permitted scope atomically. Failure must leave both state and budget unchanged.
    virtual evmc_status_code approve_frame(const evmc::address& sender, const evmc::address& target,
        uint8_t scope, const evmc::uint256be& max_cost, int64_t& state_gas_left) noexcept = 0;

protected:
    ~FrameApprovalHost() = default;
};

/// Transaction data supplied by the host for one frame and visible to its nested calls.
struct FrameContext
{
    const VerifiedClaims& claims;
    evmc::bytes32 nonce{};
    evmc::address sender{};
    evmc::bytes32 max_priority_fee_per_gas{};
    evmc::bytes32 max_fee{};
    uint64_t blob_count = 0;
    evmc::bytes32 signing_hash{};
    std::span<const FrameInfo> frames;
    uint64_t frame_index = 0;

    /// The final eight bytes of the 40-byte signing hash (#12931 and #12932).
    /// Requires variable claims. The first 32 bytes are signing_hash.
    std::optional<uint64_t> signing_hash_extension;

    /// EIPs #12907 restricts approval flags to VERIFY frames.
    bool verify_only_approval = false;
    FrameApprovalHost* approval_host = nullptr;
    evmc::uint256be max_cost{};

    /// Set only during contract proof verification. STATICCALL is then
    /// restricted to the active precompiles of the selected revision.
    bool (*proof_precompile)(Revision, const evmc::address&) noexcept = nullptr;
};

/// Executes a non-proof frame with frame instructions enabled for this call.
/// Nested calls using vm_ctx inherit frame. The caller retains ownership of frame and its claims.
EVMONE_EXPORT evmc::Result execute_frame(VM& vm, VMContext& vm_ctx, evmc::Host& host, Revision rev,
    const evmc_message& msg, evmc::bytes_view code, const FrameContext& frame) noexcept;
}  // namespace evmone
