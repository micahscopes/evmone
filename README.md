# evmone

[![ethereum badge]][ethereum]
[![readme style standard badge]][standard readme]
[![codecov badge]][codecov]
[![codspeed badge]][codspeed]
[![circleci badge]][circleci]
[![appveyor badge]][appveyor]
[![license badge]][Apache License, Version 2.0]

> Fast Ethereum Virtual Machine implementation

_evmone_ is a C++ implementation of the Ethereum Virtual Machine (EVM). 
Created by members of the [Ipsilon] (ex-[Ewasm]) team, the project aims for clean, standalone EVM implementation 
that can be imported as an execution module by Ethereum Client projects. 
The codebase of _evmone_ is optimized to provide fast and efficient execution of EVM smart contracts.

### Characteristic of evmone

1. Exposes the [EVMC] API.
2. Requires C++23 standard.
3. The [intx] library is used to provide 256-bit integer precision.
4. The [ethash] library is used to provide Keccak hash function implementation
   needed for the special `KECCAK256` instruction.
5. Contains two interpreters: 
   - **Baseline** (default)
   - **Advanced** (select with the `advanced` option)

### Baseline Interpreter

1. Provides relatively straight-forward but efficient EVM implementation.
2. Performs only minimalistic `JUMPDEST` analysis.

### Advanced Interpreter

1. The _indirect call threading_ is the dispatch method used -
   a loaded EVM program is a table with pointers to functions implementing virtual instructions.
2. The gas cost and stack requirements of a block of instructions are precomputed 
   and applied once per block during execution.
3. Performs extensive and expensive bytecode analysis before execution.


## Usage

### As an EVMC module

evmone implements the [EVMC] API for Ethereum Virtual Machines.
The evmone shared library can be loaded by an EVMC host application.
To execute, the host application also needs a VM context, which only the C++ API creates: `evmone::create_vm_context()` in `evmone/evmone.hpp`.
Prebuilt libraries are available from [Releases].
evmone vendors EVMC (in `evmc/`); to be ABI compatible, the host application must use EVMC headers with the same ABI version (the vendored headers are in `evmc/include`).

### Building from source

To build the evmone EVMC module (shared library), test, and benchmark:

1. Fetch the source code:
   ```
   git clone --recursive https://github.com/ethereum/evmone
   cd evmone
   ```

2. Configure the project build and dependencies:
   ##### Linux / OSX
   ```
   cmake -S . -B build -DEVMONE_TESTING=ON
   ```

   ##### Windows
   ```
   cmake -S . -B build -DEVMONE_TESTING=ON -G "Visual Studio 16 2019" -A x64
   ```
   
3. Build:
   ```
   cmake --build build --parallel
   ```


4. Run the unit tests or benchmarking tool:
   ```
   build/bin/evmone-unittests
   build/bin/evmone-bench test/evm-benchmarks/benchmarks
   ```

### Precompiles

Ethereum Precompiled Contracts (_precompiles_ for short) are implemented in two places:
the core parts are in the `evmone_precompiles` library (`lib/evmone_precompiles`),
and the dispatch is in the evmone state library (`test/state`),
which is built with the evmone tools (`EVMONE_TOOLS`).
Two CMake options switch a precompile to an external library instead:

1. `EVMONE_PRECOMPILES_LIBSECP256K1=ON` uses [libsecp256k1] for `ecrecover`.
   The built-in `ecrecover` has degraded performance, so this can be enabled to speed it up.
   The library is fetched and built with evmone.
2. `EVMONE_PRECOMPILES_GMP=ON` uses [GMP] for `expmod`.
   This requires the GMP library (e.g. libgmp-dev) at build and execution time.

### Docker

> [!NOTE]
> This section is outdated: the Docker image is not updated regularly.

Docker images with evmone are available on Docker Hub:
https://hub.docker.com/r/ethereum/evmone.

Having the evmone shared library inside a docker is not very useful on its own,
but the image can be used as the base of another one, or you can run benchmarks 
with it.

```bash
docker run --entrypoint evmone-bench ethereum/evmone /src/test/benchmarks
```

### Experimental frame execution

`execute_frame` enables frame instructions for an Amsterdam call and its
nested calls. The frame path uses the baseline interpreter, including on
VMs configured for advanced execution. The host supplies an approval
journal and the transaction's maximum escrow. Ordinary EVMC calls keep
their existing instruction set.

For the paired wide-signing drafts, the state library's
`resolve_frame_proofs` reads an unkeyed type-6 envelope, derives the signing
preimage and checks the protocol proofs. The caller supplies the leanSPHINCS
verifier. The resulting budget computes escrow from the block fees, including
the calldata floor and the transaction fee cap. Given final receipt charges
and the refund counter, `FrameBudget::settle` computes gas and the fee split.
`State::settle_frame` applies the split once against the approved escrow.
The optional `transition_frame_transaction` state transition takes the remaining block
capacity and an unkeyed envelope. It checks the nonce and fee budget before
verifying signatures. It runs the frames in order and returns receipts, logs
and a state diff. A rejected transaction leaves the input state unchanged.
The caller supplies the leanSPHINCS verifier and selects whether approval
is restricted to VERIFY. Ordinary transactions use the existing transition.

Select `FrameProfile::bogota` for fixed claims, `variable` for length-prefixed
claims or `wide` for length-prefixed claims with the signing hash extension.
All three profiles support secp256k1. Only the wide profile supports the
40-byte leanSPHINCS proof in the mixed fixture.
Bogota uses a hashed 36-byte public key and a padded 36-byte message.
Contract verifiers execute in a separate static context with restricted
opcodes. Restoring a new storage slot to zero refunds the frame that paid
for it. The state journal restores both the charge and its owner on rollback.
`validate_frame_transaction` checks the unkeyed envelope and derives its
transaction hash without running any proof or account code.

The optional unit tests use the same files as the hevm concrete tests.
Generate them with `tools/frame-sphincs-vectors`, `tools/frame-mixed-vector`,
`tools/frame-wide-vectors` and `tools/frame-fee-vectors` from the hevm frame
branch. The 18 signing cases
include keyed and unkeyed digests. The host does not enforce keyed nonces.

```sh
export EVMONE_SPHINCS_VECTORS="$PWD/sphincs.txt"
export EVMONE_TRANSACTION_VECTORS="$PWD/transactions.txt"
export EVMONE_FEE_VECTORS="$PWD/fee.txt"
export EVMONE_FRAME_STATES="$PWD/fee-states.json"
export EVMONE_WIDE_VECTORS="$PWD/wide.txt"
export EVMONE_MIXED_VECTOR="$PWD/mixed.txt"
build/bin/evmone-unittests --gtest_filter='*frame_fee_states*:*frame_mixed*:*frame_schedule*:*frame_sphincs*:frame_signing.*:frame_budget.*:frame_static.*'
```

For the 78 transaction checks, run the hevm tool
`tools/frame-transaction-vectors` on the directory
`transaction_tests/for_bogota/bogota/eip8141_frame_transactions` from the
[frame fixtures](https://github.com/ethereum/execution-specs/tree/0e5e8db25af8371453444d6c8778966a47d219b0)
and save its output as `transactions.txt`. The checks compare acceptance
and, for valid transactions, the sender, intrinsic gas and transaction hash.

For the 28 fee tests, generate the Bogota state fixtures from the same revision
with `fill --fork Bogota tests/bogota/eip8141_frame_transactions/test_fee_budget.py`.
Set `fees` to the resulting `fee_budget` directory. Check the six file hashes
with `tools/frame-fee-vectors "$fees" > fee.txt` from the hevm branch, then run
`jq -s add "$fees"/*.json > fee-states.json`. The replay starts from each
fixture’s pre-state and signed bytes. It checks acceptance and the final state
root, plus the payer, transaction hash and gas receipts on success.

To run the broader replay, generate all state cases at the same execution-specs
revision with `fill --fork Bogota tests/bogota/eip8141_frame_transactions`.
Set `states` to the resulting `state_tests/for_bogota/bogota/eip8141_frame_transactions`
directory and `sphincs` to a checkout of ethereum/lean-sphincs containing
`e03316dff00781c6e11a9ddaba15d3f6b63a87d5`. The tools verify the fixture and
Solidity source digests. The build permits a local Solidity 0.8.x compiler
from 0.8.24 onward by relaxing the exact version pragma.

```sh
tools/frame-bogota-states "$states" > bogota-states.json
tools/frame-compact-verifier "$sphincs" > compact.txt
export EVMONE_BOGOTA_STATES="$PWD/bogota-states.json"
export EVMONE_COMPACT_VERIFIER="$PWD/compact.txt"
build/bin/evmone-unittests --gtest_filter='*frame_fee_states*'
```

This input takes precedence over `EVMONE_FRAME_STATES`. Of 1,621 state cases,
the test runs all 1,477 signed type-6 transactions, including the 28 fee cases.
It compares frame logs and receipts and the final state root. Invalid cases
are checked for rejection without distinguishing exception categories. The
remaining 144 ordinary transactions are outside this frame-only runner.

## References

1. [Efficient gas calculation algorithm for EVM](docs/efficient_gas_calculation_algorithm.md)

## Maintainer

Paweł Bylica [@chfast]

## License

[![license badge]][Apache License, Version 2.0]

Licensed under the [Apache License, Version 2.0].


[@chfast]: https://github.com/chfast
[appveyor]: https://ci.appveyor.com/project/chfast/evmone/branch/main
[circleci]: https://circleci.com/gh/ethereum/evmone/tree/main
[codecov]: https://codecov.io/gh/ethereum/evmone/
[codspeed]: https://app.codspeed.io/ipsilon/evmone
[Apache License, Version 2.0]: LICENSE
[ethereum]: https://ethereum.org
[EVMC]: https://github.com/ethereum/evmc
[Ipsilon]: https://github.com/ipsilon
[Ewasm]: https://github.com/ewasm
[GMP]: https://gmplib.org
[libsecp256k1]: https://github.com/bitcoin-core/secp256k1
[intx]: https://github.com/chfast/intx
[ethash]: https://github.com/chfast/ethash
[Releases]: https://github.com/ethereum/evmone/releases
[standard readme]: https://github.com/RichardLitt/standard-readme

[appveyor badge]: https://img.shields.io/appveyor/ci/chfast/evmone/main.svg?logo=appveyor
[circleci badge]: https://img.shields.io/circleci/project/github/ethereum/evmone/main.svg?logo=circleci
[codecov badge]: https://img.shields.io/codecov/c/github/ethereum/evmone.svg?logo=codecov
[codspeed badge]: https://img.shields.io/endpoint?url=https://codspeed.io/badge.json
[ethereum badge]: https://img.shields.io/badge/ethereum-EVM-informational.svg?logo=ethereum
[license badge]: https://img.shields.io/github/license/ethereum/evmone.svg?logo=apache
[readme style standard badge]: https://img.shields.io/badge/readme%20style-standard-brightgreen.svg
