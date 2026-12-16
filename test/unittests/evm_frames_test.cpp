// evmone: Fast Ethereum Virtual Machine implementation
// SPDX-License-Identifier: Apache-2.0

#include "evm_fixture.hpp"
#include <evmone/frames.hpp>

using namespace evmc::literals;
using namespace evmone;
using namespace evmone::test;

TEST_P(evm, frame_claim_encodings)
{
    rev = Revision::AMSTERDAM;
    const auto verifier = 0x81a1_address;
    const auto signing_hash = 0x5a_bytes32;
    VerifiedClaims fixed{ClaimEncoding::fixed};
    const auto fixed_claim = intx::be::store<evmc_bytes32>(intx::uint256{0x12});
    bytes claim{fixed_claim.bytes, sizeof(fixed_claim)};
    claim.append(signing_hash.bytes, sizeof(signing_hash));
    ASSERT_TRUE(fixed.insert(verifier, claim));

    const auto legacy =
        bytecode{8} + OP_TXPARAM + bytecode{0x12} + bytecode{verifier} + OP_HASCLAIM + ret_top();
    execute(legacy);
    EXPECT_STATUS(EVMC_UNDEFINED_INSTRUCTION);

    msg.gas = 1000;
    const FrameContext fixed_frame{.claims = fixed, .signing_hash = signing_hash};
    result = execute_frame(vm, *vm_ctx, host, rev, msg, legacy, fixed_frame);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(1);

    VerifiedClaims variable{ClaimEncoding::variable};
    EXPECT_FALSE(variable.insert(verifier, claim));
    claim.insert(0, {32, 32});
    ASSERT_TRUE(variable.insert(verifier, claim));
    const FrameContext variable_frame{.claims = variable, .signing_hash = signing_hash};
    msg.input_data = claim.data();
    msg.input_size = claim.size();

    const auto lookup =
        calldatacopy(0, 0, 66) + bytecode{66} + bytecode{0} + bytecode{verifier} + OP_HASCLAIM;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, lookup + ret_top(), variable_frame);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(1);

    const auto miss = bytecode{66} + bytecode{0} + bytecode{verifier} + OP_HASCLAIM;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, miss, variable_frame);
    EXPECT_EQ(result.gas_left, 1000 - (9 + 3 + 9 + 9));

    const auto oversized =
        bytecode{131} + push(~intx::uint256{0}) + bytecode{verifier} + OP_HASCLAIM;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, oversized, variable_frame);
    EXPECT_EQ(result.gas_left, 1000 - (9 + 3));

    for (const auto selector : {0x05, 0x10, 0x108})
    {
        result = execute_frame(vm, *vm_ctx, host, rev, msg,
            bytecode{static_cast<uint64_t>(selector)} + OP_TXPARAM, variable_frame);
        EXPECT_STATUS(EVMC_FAILURE);
    }

    execute(legacy);
    EXPECT_STATUS(EVMC_UNDEFINED_INSTRUCTION);
}
