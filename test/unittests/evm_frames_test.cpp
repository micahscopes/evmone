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
    const std::array frames{FrameInfo{}};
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
    const FrameContext fixed_frame{.claims = fixed, .signing_hash = signing_hash, .frames = frames};
    result = execute_frame(vm, *vm_ctx, host, rev, msg, legacy, fixed_frame);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(1);

    VerifiedClaims variable{ClaimEncoding::variable};
    EXPECT_FALSE(variable.insert(verifier, claim));
    claim.insert(0, {32, 32});
    ASSERT_TRUE(variable.insert(verifier, claim));
    const FrameContext variable_frame{
        .claims = variable, .signing_hash = signing_hash, .frames = frames};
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

TEST_P(evm, frame_wide_signing_hash)
{
    rev = Revision::AMSTERDAM;
    const std::array frames{FrameInfo{}};
    msg.gas = 1000;
    const auto hash = 0x3cde9d5eea3a052b4ad849a32c94c9f169778df2d0a101e232716b49d662d2fd_bytes32;
    constexpr auto extension = uint64_t{0xfcc48bb28249abbe};

    // Resolved leanSPHINCS claim from ethereum/EIPs#12932 at
    // ee55b43689c992616afdf5c4f83bf369ebd63d88.
    const auto claim = evmc::from_hex(
        "28287738fcd7f59fb18e3bbc9fd651c118d08f24fa60061fe4e5792cf79cf3fd4b17397b1206a7a180c2"
        "3cde9d5eea3a052b4ad849a32c94c9f169778df2d0a101e232716b49d662d2fdfcc48bb28249abbe")
                           .value();
    VerifiedClaims variable{ClaimEncoding::variable};
    ASSERT_TRUE(variable.insert(0x81a3_address, claim));

    // solc 0.8.33, optimized Yul. Copy the two lengths and key, write the overlapping
    // TXPARAM(8) and TXPARAM(16) words at 42 and 50, then return HASCLAIM(0x81a3, 0, 82).
    const auto code = bytecode{"602a5f80376008b0602a526010b060325260525f6181a3b45f5260205ff3"};
    msg.input_data = claim.data();
    msg.input_size = 42;
    FrameContext frame{.claims = variable, .signing_hash = hash, .frames = frames};
    result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
    EXPECT_STATUS(EVMC_FAILURE);

    frame.signing_hash_extension = extension;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(1);

    frame.signing_hash_extension = extension ^ 1;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(0);

    const VerifiedClaims fixed{ClaimEncoding::fixed};
    const FrameContext invalid{
        .claims = fixed, .frames = frames, .signing_hash_extension = extension};
    result = execute_frame(vm, *vm_ctx, host, rev, msg, {}, invalid);
    EXPECT_STATUS(EVMC_ARGUMENT_OUT_OF_RANGE);
}

TEST_P(evm, frame_data_and_receipts)
{
    rev = Revision::AMSTERDAM;
    msg.gas = 1000;
    const VerifiedClaims claims{ClaimEncoding::fixed};
    const auto input = evmc::from_hex("010203").value();
    const std::array frames{
        FrameInfo{
            .mode = FrameMode::proof, .proof_data_size = 130, .receipt = FrameReceipt{1, 42, 0}},
        FrameInfo{.mode = FrameMode::verify, .data = input},
    };
    const FrameContext frame{.claims = claims, .frames = frames, .frame_index = 1};
    const auto run = [&](const bytecode& code) {
        result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
    };

    run(bytecode{4} + bytecode{0} + OP_FRAMEPARAM + ret_top());
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(130);
    run(bytecode{0x0a} + bytecode{0} + OP_FRAMEPARAM + ret_top());
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(42);
    run(bytecode{0x0a} + bytecode{1} + OP_FRAMEPARAM);
    EXPECT_STATUS(EVMC_FAILURE);

    run(bytecode{1} + bytecode{1} + OP_FRAMEDATALOAD + ret_top());
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(intx::uint256{0x0203} << 240);
    run(bytecode{1} + bytecode{32} + bytecode{1} + bytecode{0} + OP_FRAMEDATACOPY + ret(0, 32));
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(intx::uint256{0x0203} << 240);

    run(bytecode{0} + bytecode{0} + OP_FRAMEDATALOAD);
    EXPECT_STATUS(EVMC_FAILURE);
    run(bytecode{0} + bytecode{0} + bytecode{0} + bytecode{0} + OP_FRAMEDATACOPY);
    EXPECT_STATUS(EVMC_FAILURE);
    run(push(intx::uint256{1} << 64) + bytecode{0} + OP_FRAMEDATALOAD);
    EXPECT_STATUS(EVMC_FAILURE);
}
