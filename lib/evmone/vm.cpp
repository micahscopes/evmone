// evmone: Fast Ethereum Virtual Machine implementation
// Copyright 2018 The evmone Authors.
// SPDX-License-Identifier: Apache-2.0

/// @file
/// EVMC instance (class VM) and entry point of evmone is defined here.

#include "vm.hpp"
#include "advanced_execution.hpp"
#include "baseline.hpp"
#include "vm_context.hpp"
#include <evmone/evmone.h>
#include <evmone/frames.hpp>
#include <cassert>
#include <iostream>

namespace evmone
{
namespace
{
void destroy(evmc_vm* vm) noexcept
{
    assert(vm != nullptr);
    VMDeleter{}(static_cast<VM*>(vm));
}

evmc_set_option_result set_option(evmc_vm* c_vm, char const* c_name, char const* c_value) noexcept
{
    const auto name = (c_name != nullptr) ? std::string_view{c_name} : std::string_view{};
    const auto value = (c_value != nullptr) ? std::string_view{c_value} : std::string_view{};
    auto& vm = *static_cast<VM*>(c_vm);

    if (name == "advanced")
    {
        c_vm->execute = evmone::advanced::execute;
        return EVMC_SET_OPTION_SUCCESS;
    }
    else if (name == "cgoto")
    {
#if EVMONE_CGOTO_SUPPORTED
        if (value == "no")
        {
            vm.cgoto = false;
            return EVMC_SET_OPTION_SUCCESS;
        }
        return EVMC_SET_OPTION_INVALID_VALUE;
#else
        return EVMC_SET_OPTION_INVALID_NAME;
#endif
    }
    else if (name == "trace")
    {
        vm.add_tracer(create_instruction_tracer(std::clog));
        return EVMC_SET_OPTION_SUCCESS;
    }
    else if (name == "histogram")
    {
        vm.add_tracer(create_histogram_tracer(std::clog));
        return EVMC_SET_OPTION_SUCCESS;
    }
    else if (name == "opcode.count")
    {
        vm.add_tracer(create_instruction_counter(value));
        return EVMC_SET_OPTION_SUCCESS;
    }
    return EVMC_SET_OPTION_INVALID_NAME;
}

}  // namespace


VM::VM() noexcept
  : evmc_vm{
        EVMC_ABI_VERSION,
        "evmone",
        PROJECT_VERSION,
        evmone::destroy,
        evmone::baseline::execute,
        evmone::set_option,
    }
{}

// Validate the whole frame list before any frame can observe its metadata.
// Signatures, proof admission and transaction fees remain host responsibilities.
static bool valid_frame_context(const FrameContext& context) noexcept
{
    const auto frames = context.frames;
    if (frames.size() > 64 || context.frame_index >= frames.size() ||
        frames[context.frame_index].mode == FrameMode::proof ||
        (context.signing_hash_extension && context.claims.encoding() != ClaimEncoding::variable))
        return false;

    bool in_batch = false;
    bool proof_prefix = true;
    for (const auto& frame : frames)
    {
        const auto approval = (frame.flags & 3) != 0;
        const auto batch_next = (frame.flags & 4) != 0;
        if (frame.mode > FrameMode::proof || frame.flags >= 8 ||
            (frame.mode != FrameMode::sender && frame.value != evmc::bytes32{}) ||
            (context.verify_only_approval && approval && frame.mode != FrameMode::verify) ||
            ((in_batch || batch_next) && (approval || frame.mode == FrameMode::verify)))
            return false;
        if (frame.mode == FrameMode::proof)
        {
            if (!proof_prefix || frame.flags != 0 || frame.state_gas_limit != 0)
                return false;
        }
        else
            proof_prefix = false;
        in_batch = batch_next;
    }
    return !in_batch;
}

evmc::Result execute_frame(VM& vm, VMContext& vm_ctx, evmc::Host& host, Revision rev,
    const evmc_message& msg, evmc::bytes_view code, const FrameContext& frame) noexcept
{
    if (rev < Revision::AMSTERDAM || !valid_frame_context(frame))
        return evmc::Result{EVMC_ARGUMENT_OUT_OF_RANGE};

    const auto previous = std::exchange(vm_ctx.frame, &frame);
    auto result = execute(vm, vm_ctx, host, rev, msg, code);
    vm_ctx.frame = previous;
    return result;
}

VMPtr create_vm() noexcept
{
    return VMPtr{new VM};
}

void VMDeleter::operator()(VM* vm) const noexcept
{
    delete vm;
}
}  // namespace evmone

extern "C" {
EVMC_EXPORT evmc_vm* evmc_create_evmone() noexcept
{
    return evmone::create_vm().release();
}
}
