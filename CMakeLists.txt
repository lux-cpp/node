# Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause-Eco
#
# node — a running consensus node: the consensus engine + a ZAP vote mesh over
# real TCP sockets. Layering (each layer below is REUSED unmodified):
#
#   blst → bls_signature → consensus (the gate + Node, and its BLS domain)
#     [all built by the consensus checkout's CMakeLists, added as a subdirectory]
#   lux::zap wire codec (zap-cpp-core, header-only)
#     ──────────────────────── NEW in node ────────────────────────
#   FrameReader (non-blocking reassembler, header-only)
#   MeshVoteTransport (VoteTransport over N TCP sockets, header-only)
#   Node2Host (listen/accept/dial mesh + drive the Node)   ← the one .cpp
#
# Reused, NOT vendored: the consensus checkout (the engine) and the luxcpp
# checkout (blst, cevm::crypto::bls, zap-cpp-core). Both are found automatically
# where they actually sit; -DCONSENSUS_DIR / -DLUXCPP_ROOT override.

cmake_minimum_required(VERSION 3.20)
project(node LANGUAGES C CXX ASM)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

# Sanitizer for node's + consensus's OWN code (NOT the reused blst/bls assembly
# crypto). TSan here is load-bearing: the mesh setup is multi-threaded and the gate
# mutex is exercised across threads. Usage: -DNODE_SANITIZE=thread  (or address,undefined)
set(NODE_SANITIZE "" CACHE STRING "Sanitizer for node+consensus code (e.g. thread | address,undefined)")
# Propagate to the consensus subdir so the reused gate is instrumented to match,
# while blst/bls_signature stay clean (consensus scopes it the same way).
if (NODE_SANITIZE AND NOT CONSENSUS_SANITIZE)
  set(CONSENSUS_SANITIZE "${NODE_SANITIZE}" CACHE STRING "" FORCE)
endif()

# find_checkout(VAR MARKER candidate...) — first candidate holding MARKER wins.
# One search, used for both reused trees, so "where does X live" is stated once.
function(find_checkout out marker)
  foreach(_root ${ARGN})
    get_filename_component(_abs "${_root}" ABSOLUTE)
    if(EXISTS "${_abs}/${marker}")
      set(${out} "${_abs}" PARENT_SCOPE)
      return()
    endif()
  endforeach()
  set(${out} "${out}-NOTFOUND" PARENT_SCOPE)
endfunction()

# consensus — the C++ consensus lives in the luxcpp checkout, so look there first.
# The sibling candidate stays for a side-by-side checkout, but it is LAST and it is
# why the marker is a header rather than a directory name: beside node in the lux
# checkout sits luxfi/consensus, the GO implementation, under the very same name.
# Matching on include/lux/consensus/node.hpp is what tells the two apart.
find_checkout(_consensus "include/lux/consensus/node.hpp"
  "${CMAKE_SOURCE_DIR}/../../luxcpp/consensus"
  "${CMAKE_SOURCE_DIR}/../luxcpp/consensus"
  "${CMAKE_SOURCE_DIR}/../consensus")

# cevm — the C++ EVM that executes the C-Chain's blocks. Found the same way the
# other reused trees are, and matched on a source file rather than the directory
# name for the same reason: `cevm` is also the name of a Go binding and of a
# Conan package. lib/evm/state/processor.hpp is what identifies the checkout.
find_checkout(_cevm "lib/evm/state/processor.hpp"
  "${CMAKE_SOURCE_DIR}/../cevm"
  "${CMAKE_SOURCE_DIR}/../../luxcpp/cevm"
  "${CMAKE_SOURCE_DIR}/../luxcpp/cevm")

# luxcpp — blst + cevm::crypto::bls + zap-cpp-core all live under one root.
find_checkout(_luxcpp "blst/bindings/blst.h"
  "${CMAKE_SOURCE_DIR}/../../luxcpp"
  "${CMAKE_SOURCE_DIR}/../luxcpp"
  "${CMAKE_SOURCE_DIR}/..")


set(CONSENSUS_DIR "${_consensus}"                    CACHE PATH "consensus checkout")
set(CEVM_DIR       "${_cevm}"                          CACHE PATH "cevm checkout")
set(LUXCPP_ROOT    "${_luxcpp}"                        CACHE PATH "luxcpp checkout root")
set(ZAP_DIR        "${LUXCPP_ROOT}/zap-cpp-core/include" CACHE PATH "zap-cpp-core include root")

foreach(_p "${CONSENSUS_DIR}/CMakeLists.txt"
           "${CEVM_DIR}/lib/evm/state/processor.hpp"
           "${ZAP_DIR}/lux/zap/wire.hpp"
           "${LUXCPP_ROOT}/blst/bindings/blst.h"
           "${LUXCPP_ROOT}/crypto/bls/cpp/bls_signature.cpp")
  if(NOT EXISTS "${_p}")
    message(FATAL_ERROR "node: required reused asset not found: ${_p}\n"
                        "searched for consensus and luxcpp beside this checkout; "
                        "set -DCONSENSUS_DIR=/path/to/consensus -DLUXCPP_ROOT=/path/to/luxcpp")
  endif()
endforeach()
message(STATUS "node: consensus = ${CONSENSUS_DIR}")
message(STATUS "node: luxcpp     = ${LUXCPP_ROOT}")
message(STATUS "node: cevm       = ${CEVM_DIR}")

# cevm's dependencies (intx, nlohmann_json, lux-crypto, bls, lux-zap-core) come
# from Conan, so node is configured with the toolchain Conan generated for it.
# Saying so here — rather than failing 200 lines later inside cevm's
# find_package(intx) — is the difference between a build you can fix and one you
# have to bisect.
if(NOT TARGET intx::intx AND NOT CMAKE_TOOLCHAIN_FILE)
  message(FATAL_ERROR
    "node: cevm's dependencies come from Conan and no toolchain was given.\n"
    "  conan install ${CEVM_DIR} -pr ${CEVM_DIR}/.github/conan/manylinux-relax.profile \\\n"
    "    -s build_type=Release -s compiler.cppstd=gnu20 \\\n"
    "    --output-folder=${CEVM_DIR}/build-node --build=missing\n"
    "  cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=${CEVM_DIR}/build-node/build/Release/generators/conan_toolchain.cmake")
endif()

find_package(Threads REQUIRED)

# ── AWS-LC — the ONLY TLS stack on this machine offering luxd's mandatory
#    X25519MLKEM768 hybrid group (`network/peer/tls_config.go`'s single-
#    element CurvePreferences list). System OpenSSL here is 3.0.13, which
#    predates the group entirely; AWS-LC 0.45.0 (the exact version node.rs's
#    own `aws-lc-rs` dependency resolves to) has it at the SAME wire codepoint
#    Go's crypto/tls assigns (`SSL_GROUP_X25519_MLKEM768 = 0x11EC`). Built
#    standalone from its own CMakeLists (its source ships inside the
#    `aws-lc-sys` crate; this repo depends on neither Cargo nor that crate,
#    only on the C library it vendors) — see LLM.md for the exact command.
#    Not a Conan package: nothing in this stack packages it.
#    Found the way the other two reused trees are found, rather than named on
#    the command line: it is a checkout beside them and it was the one
#    dependency that made configuring this repo a two-step job. -DAWSLC_SRC
#    and -DAWSLC_BUILD_DIR still override.
set(AWSLC_SRC       "" CACHE PATH "AWS-LC source tree (has include/openssl/ssl.h)")
set(AWSLC_BUILD_DIR "" CACHE PATH "AWS-LC build dir (has crypto/libcrypto.a, ssl/libssl.a)")
if(NOT AWSLC_SRC)
  find_checkout(AWSLC_SRC "include/openssl/ssl.h"
    "${CMAKE_SOURCE_DIR}/../aws-lc"
    "${CMAKE_SOURCE_DIR}/../../luxcpp/aws-lc"
    "${CMAKE_SOURCE_DIR}/../luxcpp/aws-lc")
endif()
if(NOT AWSLC_BUILD_DIR AND AWSLC_SRC)
  # The build is a directory under the source, and it counts only if the
  # library is actually in it: a configured-but-unbuilt tree is not an answer.
  find_checkout(AWSLC_BUILD_DIR "ssl/libssl.a"
    "${AWSLC_SRC}/build"
    "${AWSLC_SRC}/build/Release")
endif()
if(NOT AWSLC_SRC OR NOT EXISTS "${AWSLC_SRC}/include/openssl/ssl.h" OR
   NOT AWSLC_BUILD_DIR OR NOT EXISTS "${AWSLC_BUILD_DIR}/ssl/libssl.a")
  message(FATAL_ERROR
    "node: AWS-LC not found. Build it once — see LLM.md \"Building AWS-LC\" —\n"
    "then pass -DAWSLC_SRC=<...>/aws-lc -DAWSLC_BUILD_DIR=<build dir>.")
endif()
message(STATUS "node: aws-lc      = ${AWSLC_BUILD_DIR}")
add_library(awslc_crypto STATIC IMPORTED)
set_target_properties(awslc_crypto PROPERTIES IMPORTED_LOCATION "${AWSLC_BUILD_DIR}/crypto/libcrypto.a")
add_library(awslc_ssl STATIC IMPORTED)
set_target_properties(awslc_ssl PROPERTIES
  IMPORTED_LOCATION "${AWSLC_BUILD_DIR}/ssl/libssl.a"
  INTERFACE_LINK_LIBRARIES awslc_crypto
  INTERFACE_INCLUDE_DIRECTORIES "${AWSLC_SRC}/include")

# ── Reuse consensus's build (brings the blst / bls_signature / consensus targets
#    with correct include + link propagation). One build definition for the reused
#    layers — no duplication here.
add_subdirectory("${CONSENSUS_DIR}" consensus-build)

# ── Reuse cevm's build the same way. EXCLUDE_FROM_ALL because node links four of
#    its libraries and does not want its 40-odd test and benchmark binaries; they
#    stay buildable by name. Static, because luxd is one process: cevm defaults
#    to a shared library so it can be loaded as an EVMC plugin, which is not how
#    it is used here.
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(CEVM_TESTING      OFF CACHE BOOL "" FORCE)
add_subdirectory("${CEVM_DIR}" cevm-build EXCLUDE_FROM_ALL)

# ── node — the NEW host library (the only compiled unit; the rest is header-only)
# Post-quantum ML-DSA-65 + ML-KEM-768 backend selection:
#   LUX_NODE_PQ_BACKEND = AUTO (default) | LUXCPP_CRYPTO | AWSLC | GO_LIBLUXCRYPTO
#   - LUXCPP_CRYPTO: native C/C++ luxcpp/crypto (mldsa + mlkem PQClean C ABI,
#                    zero Go runtime archive). Auto-selected when adjacent
#                    luxcpp/crypto has include/lux/crypto/pq_cabi.h and built
#                    mldsa/libmldsa.a + mlkem/libmlkem.a (or when pointed at via
#                    -DLUXCPP_CRYPTO_DIR / -DLUXCPP_CRYPTO_BUILD_DIR).
#   - AWSLC:         native C/C++ via AWS-LC mldsa-native / mlkem-native
#                    (clean fallback when luxcpp/crypto is not adjacent).
#   - GO_LIBLUXCRYPTO: legacy Go c-archive libluxcrypto.a (-DLUX_NODE_NATIVE_PQ=OFF).
option(LUX_NODE_NATIVE_PQ "Use native C/C++ ML-DSA-65 + ML-KEM-768 instead of Go libluxcrypto.a" ON)
set(LUX_NODE_PQ_BACKEND "AUTO" CACHE STRING "PQ backend: AUTO | LUXCPP_CRYPTO | AWSLC | GO_LIBLUXCRYPTO")
set(LUXCPP_CRYPTO_DIR       "" CACHE PATH "luxcpp/crypto source tree (has include/lux/crypto/pq_cabi.h)")
set(LUXCPP_CRYPTO_BUILD_DIR "" CACHE PATH "luxcpp/crypto build dir (has mldsa/libmldsa.a and mlkem/libmlkem.a)")

set(_pq_resolved "${LUX_NODE_PQ_BACKEND}")
if(_pq_resolved STREQUAL "AUTO" AND NOT LUX_NODE_NATIVE_PQ)
  set(_pq_resolved "GO_LIBLUXCRYPTO")
endif()

if(_pq_resolved STREQUAL "AUTO" OR _pq_resolved STREQUAL "LUXCPP_CRYPTO")
  if(NOT LUXCPP_CRYPTO_DIR)
    find_checkout(LUXCPP_CRYPTO_DIR "include/lux/crypto/pq_cabi.h"
      "${LUXCPP_ROOT}/crypto"
      "${CMAKE_SOURCE_DIR}/../../luxcpp/crypto"
      "${CMAKE_SOURCE_DIR}/../luxcpp/crypto")
  endif()
  if(NOT LUXCPP_CRYPTO_BUILD_DIR AND LUXCPP_CRYPTO_DIR)
    find_checkout(LUXCPP_CRYPTO_BUILD_DIR "mldsa/libmldsa.a"
      "${LUXCPP_CRYPTO_DIR}/build"
      "${LUXCPP_CRYPTO_DIR}/build/Release")
  endif()
  if(LUXCPP_CRYPTO_DIR AND EXISTS "${LUXCPP_CRYPTO_DIR}/include/lux/crypto/pq_cabi.h" AND
     LUXCPP_CRYPTO_BUILD_DIR AND
     EXISTS "${LUXCPP_CRYPTO_BUILD_DIR}/mldsa/libmldsa.a" AND
     EXISTS "${LUXCPP_CRYPTO_BUILD_DIR}/mldsa/libmldsa_cpu.a" AND
     EXISTS "${LUXCPP_CRYPTO_BUILD_DIR}/mlkem/libmlkem.a" AND
     EXISTS "${LUXCPP_CRYPTO_BUILD_DIR}/mlkem/libmlkem_cpu.a")
    set(_pq_resolved "LUXCPP_CRYPTO")
  elseif(_pq_resolved STREQUAL "LUXCPP_CRYPTO")
    message(FATAL_ERROR
      "node: LUX_NODE_PQ_BACKEND=LUXCPP_CRYPTO requested, but native luxcpp/crypto "
      "pq_cabi.h and mldsa/mlkem archives were not found. Set -DLUXCPP_CRYPTO_DIR=... "
      "and -DLUXCPP_CRYPTO_BUILD_DIR=..., or use -DLUX_NODE_PQ_BACKEND=AWSLC.")
  else()
    set(_pq_resolved "AWSLC")
  endif()
endif()

if(_pq_resolved STREQUAL "LUXCPP_CRYPTO")
  message(STATUS "node: pq backend  = luxcpp/crypto native C/C++ (${LUXCPP_CRYPTO_BUILD_DIR}, no Go archive)")
  add_library(luxcpp_mldsa_cpu STATIC IMPORTED)
  set_target_properties(luxcpp_mldsa_cpu PROPERTIES IMPORTED_LOCATION "${LUXCPP_CRYPTO_BUILD_DIR}/mldsa/libmldsa_cpu.a")
  add_library(luxcpp_mldsa STATIC IMPORTED)
  set_target_properties(luxcpp_mldsa PROPERTIES
    IMPORTED_LOCATION "${LUXCPP_CRYPTO_BUILD_DIR}/mldsa/libmldsa.a"
    INTERFACE_LINK_LIBRARIES luxcpp_mldsa_cpu
    INTERFACE_INCLUDE_DIRECTORIES "${LUXCPP_CRYPTO_DIR}/include")
  add_library(luxcpp_mlkem_cpu STATIC IMPORTED)
  set_target_properties(luxcpp_mlkem_cpu PROPERTIES IMPORTED_LOCATION "${LUXCPP_CRYPTO_BUILD_DIR}/mlkem/libmlkem_cpu.a")
  add_library(luxcpp_mlkem STATIC IMPORTED)
  set_target_properties(luxcpp_mlkem PROPERTIES
    IMPORTED_LOCATION "${LUXCPP_CRYPTO_BUILD_DIR}/mlkem/libmlkem.a"
    INTERFACE_LINK_LIBRARIES luxcpp_mlkem_cpu
    INTERFACE_INCLUDE_DIRECTORIES "${LUXCPP_CRYPTO_DIR}/include")
elseif(_pq_resolved STREQUAL "AWSLC")
  if(NOT EXISTS "${AWSLC_SRC}/crypto/fipsmodule/ml_dsa/ml_dsa.h" OR
     NOT EXISTS "${AWSLC_SRC}/crypto/fipsmodule/ml_kem/ml_kem.h")
    message(FATAL_ERROR
      "node: AWS-LC PQ backend requires ML-DSA-65 and ML-KEM-768 "
      "headers under ${AWSLC_SRC}/crypto/fipsmodule/{ml_dsa,ml_kem}.")
  endif()
  message(STATUS "node: pq backend  = AWS-LC native C/C++ (ML-DSA-65 + ML-KEM-768, no Go archive)")
elseif(_pq_resolved STREQUAL "GO_LIBLUXCRYPTO")
  find_checkout(_luxcrypto "libluxcrypto.a"
    "${CMAKE_SOURCE_DIR}/../../lux/crypto/dist"
    "${CMAKE_SOURCE_DIR}/../lux/crypto/dist"
    "$ENV{LUX_LIB_DIR}")
  if(_luxcrypto)
    message(STATUS "node: pq backend  = libluxcrypto.a (${_luxcrypto})")
    add_library(luxcrypto STATIC IMPORTED)
    set_target_properties(luxcrypto PROPERTIES
      IMPORTED_LOCATION "${_luxcrypto}/libluxcrypto.a"
      INTERFACE_INCLUDE_DIRECTORIES "${_luxcrypto}")
  else()
    message(FATAL_ERROR
      "node: no libluxcrypto.a. Build it with `make dist` in luxfi/crypto, set "
      "LUX_LIB_DIR, or configure with -DLUX_NODE_PQ_BACKEND=AUTO (default).")
  endif()
else()
  message(FATAL_ERROR "node: unknown LUX_NODE_PQ_BACKEND='${_pq_resolved}'")
endif()

add_library(node STATIC
    src/mesh.cpp          # the socket dance
    src/vote_journal.cpp  # fsync-durable anti-equivocation vote journal + high-water mark
    src/cert_codec.cpp    # canonical fail-closed wire codec for Quasar QuorumCert
    src/node_host.cpp     # one Party driven over that mesh
    src/engine.cpp        # execute → decide → accept, for any VM
    src/driver.cpp        # one height, by rounds, so a dead proposer costs a round
    src/sync.cpp          # certified catch-up: takes only Quasar-certified heights
    src/network.cpp       # which chain aliases this node's network owns
    src/rpc.cpp           # HTTP JSON-RPC, and the relay to a chain's own server
    src/run.cpp           # a node on one network's spec
    src/validators.cpp    # the set-root commitment a vote binds
    src/committee.cpp     # the network description all three daemons read
    src/plugin.cpp        # a chain in another process, over ZAP
    src/signer.cpp        # this validator's own name and voting key
    src/kms.cpp           # ...or the same keys, read from the key service
    src/staking.cpp       # a luxd peer's identity: P-256 cert + NodeID + BLS + ML-DSA
    src/peer_tls.cpp      # TLS 1.3 + X25519MLKEM768, over AWS-LC
    src/keccak.cpp        # SHAKE256/cSHAKE256 and the SP 800-185 encodings under them
    src/pq_handshake.cpp  # ML-DSA-65 identity + ML-KEM-768 session, the strict-PQ link
    src/wire_v2.cpp       # canonical wire_v2 ZAP/PQ validator wire codec + ChaCha20-Poly1305 AEAD
    src/peer.cpp          # the p2p Handshake/PushQuery/vote path to a live luxd
    src/vm_abi_v1.cpp)    # HIP-1484 hanzo_vm_abi_v1 C ABI + deterministic WASM + in-process cevm
target_include_directories(node PUBLIC include "${ZAP_DIR}")
target_include_directories(node PRIVATE "${CEVM_DIR}/bin/cevm" "${CEVM_DIR}/lib/evm" "${CEVM_DIR}/include")
target_link_libraries(node PUBLIC consensus Threads::Threads awslc_ssl)
if(_pq_resolved STREQUAL "LUXCPP_CRYPTO")
  target_compile_definitions(node PUBLIC LUX_NODE_PQ_LUXCPP_CRYPTO=1)
  target_link_libraries(node PUBLIC luxcpp_mldsa luxcpp_mlkem)
elseif(_pq_resolved STREQUAL "AWSLC")
  target_compile_definitions(node PUBLIC LUX_NODE_NATIVE_PQ=1)
  target_include_directories(node PRIVATE
    "${AWSLC_SRC}/crypto/fipsmodule/ml_dsa"
    "${AWSLC_SRC}/crypto/fipsmodule/ml_kem")
else()
  target_link_libraries(node PUBLIC luxcrypto)
  # A Go archive brings its own runtime, which wants the platform frameworks it
  # calls into. Whole-archive so the runtime's initializer survives dead-strip:
  # nothing in C++ calls it, and a linker that keeps only what is called drops it.
  if(APPLE)
    target_link_libraries(node PUBLIC
      "-Wl,-force_load,${_luxcrypto}/libluxcrypto.a"
      "-framework CoreFoundation" "-framework Security" resolv)
  else()
    target_link_libraries(node PUBLIC -Wl,--whole-archive luxcrypto -Wl,--no-whole-archive)
  endif()
endif()
# evm-state carries the StateDB, process_block and the Merkle-Patricia-Trie; evm
# is the interpreter behind evmc_create_cevm. lux::crypto-secp256k1 is what
# recovers a transaction's sender, and nlohmann_json is the RPC's codec.
# find_package again at THIS level, not because cevm forgot to: an imported
# target a subdirectory creates is scoped to that subdirectory, so node has to
# ask for the two it links by name itself. Same packages, same Conan-generated
# configs, resolved a second time — not a second source of truth.
find_package(crypto CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
target_link_libraries(node PUBLIC evm-state evm lux::crypto-secp256k1 lux::crypto-sha256 nlohmann_json::nlohmann_json)

# Optional zstd for Tag::CompressedZstd (1) p2p frame decompression.
find_path(ZSTD_INCLUDE_DIR zstd.h
  HINTS /opt/homebrew/opt/zstd/include /opt/homebrew/include /usr/local/include /usr/include)
find_library(ZSTD_LIBRARY NAMES zstd libzstd
  HINTS /opt/homebrew/opt/zstd/lib /opt/homebrew/lib /usr/local/lib /usr/lib)
if(ZSTD_INCLUDE_DIR AND ZSTD_LIBRARY)
  message(STATUS "node: zstd        = ${ZSTD_LIBRARY}")
  target_compile_definitions(node PUBLIC LUX_NODE_HAS_ZSTD=1)
  target_include_directories(node PUBLIC "${ZSTD_INCLUDE_DIR}")
  target_link_libraries(node PUBLIC "${ZSTD_LIBRARY}")
else()
  message(STATUS "node: zstd        = not found (CompressedZstd frames disabled)")
endif()

target_compile_options(node PRIVATE -Wall -Wextra -Wpedantic)

# ── luxd — this node on a local Lux chain
add_executable(luxd src/luxd.cpp)
target_link_libraries(luxd PRIVATE node)
target_compile_options(luxd PRIVATE -Wall -Wextra)

# ── lux-join — a validator on a REAL, external luxd network (not this node's
#   own self-referential mesh): PQ-gated TLS, the p2p Handshake, and a signed
#   Quasar vote on whatever luxd proposes. See LLM.md.
add_executable(lux-join src/lux_join_main.cpp)
target_link_libraries(lux-join PRIVATE node)
target_compile_options(lux-join PRIVATE -Wall -Wextra)

# ── tests — one registration, one list
#   frame_reader    the reassembler in isolation (fragmentation, batching, limits)
#   wire_vector     the bytes on the wire, written from the spec and read off a socket
#   mesh_transport  what one hostile or dead socket can do to this node
#   mesh_formation  mesh setup is bounded, and a missing validator is not a dead cluster
#   node_cluster   five hosts finalize over a real loopback mesh
#   node_liveness  down + wedged-but-present validators routed around, on the wire
#   boot_floor      a restarted validator does not re-sign a height it decided
#   hostile_decode  what a stranger can send the two decoders that take his bytes
#   set_root        the validator-set commitment, against Go's encoding
#   committee       the network description: the parse, the refusals, the root,
#                   and the possession proof that is checked rather than trusted
#   chain_route     every spelling of a chain's path reaches that one chain
#   archive_proxy   what a relayed answer's status is, when this node is a proxy
#   pq_handshake    the strict-PQ peer handshake: Go's own answers to the three
#                   derivations, then a full exchange over a real socket pair
#   pq_vector       the validator link held to a handshake the GO node produced:
#                   its frames, its names, its session key (LP-10602)
#   engine          reject after give-up, drop after a failed verify, and a
#                   chain that refuses to build or parse does not stop the node
#   run             what a node refuses before it starts: a spec whose genesis
#                   names another chain, a network no spec has
#   kms             a validator's keys read from the key service: the secret's
#                   parse and its refusals, the flags, and the sign-in + read
#                   over a real loopback server, plain and TLS
#   plugin          cevm's EVM plugin, started the way the Go node starts one
#                   and driven through a height over ZAP
enable_testing()

set(NODE_TESTS frame_reader wire_vector wire_v2 mesh_transport mesh_formation node_cluster node_liveness view_change boot_floor vote_journal sync_cert hostile_decode set_root committee chain_route env_registry archive_proxy pq_handshake pq_vector crypto_vectors run engine kms vote_binding)
foreach(_t ${NODE_TESTS})
    add_executable(${_t}_test test/${_t}_test.cpp)
    target_link_libraries(${_t}_test PRIVATE node)
    target_compile_options(${_t}_test PRIVATE -Wall -Wextra)
    add_test(NAME ${_t} COMMAND ${_t}_test)
    # cevm is a subdirectory and registers its own tests, which this build does
    # not compile; the label is what says which tests are this repository's.
    set_tests_properties(${_t} PROPERTIES LABELS node)
endforeach()

# The plugin test drives THIS build's EVM plugin — cevm's, the one the node runs
# its chain in — the way the node does, so it is built with the test.
add_executable(plugin_test test/plugin_test.cpp)
target_link_libraries(plugin_test PRIVATE node)
target_compile_options(plugin_test PRIVATE -Wall -Wextra)
add_dependencies(plugin_test cevm-bin)
add_test(NAME plugin COMMAND plugin_test $<TARGET_FILE:cevm-bin>)
set_tests_properties(plugin PROPERTIES LABELS node)

# Reference C99 shared-library VM plugin exporting hanzo_vm_abi_v1_entry,
# loaded via dlopen in vm_abi_v1_test alongside the deterministic WASM host
# and in-process cevm HVM1 adapter.
add_library(hanzo_vm_ref_v1 SHARED test/ref_vm_v1.c)
target_include_directories(hanzo_vm_ref_v1 PRIVATE include)
set_target_properties(hanzo_vm_ref_v1 PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON)

add_executable(vm_abi_v1_test test/vm_abi_v1_test.cpp)
target_link_libraries(vm_abi_v1_test PRIVATE node)
target_include_directories(vm_abi_v1_test PRIVATE "${CEVM_DIR}/bin/cevm" "${CEVM_DIR}/lib/evm" "${CEVM_DIR}/include")
target_compile_options(vm_abi_v1_test PRIVATE -Wall -Wextra)
add_dependencies(vm_abi_v1_test hanzo_vm_ref_v1)
add_test(NAME vm_abi_v1 COMMAND vm_abi_v1_test $<TARGET_FILE:hanzo_vm_ref_v1>)
set_tests_properties(vm_abi_v1 PROPERTIES LABELS node)

# The committee test reads REAL FILES — the same files the Rust node reads, so
# "both accept this" is a fact about one artifact rather than about two string
# literals that were typed twice.
target_compile_definitions(committee_test PRIVATE
  COMMITTEE_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/test/committee")

# Same discipline for the link: the vector is a file, and it came off a wire
# with a Go node at the other end of it.
target_compile_definitions(pq_vector_test PRIVATE
  PQ_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/test/pq")
target_compile_definitions(crypto_vectors_test PRIVATE
  PQ_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/test/pq")

target_compile_definitions(wire_v2_test PRIVATE
  WIRE_V2_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/test/wire")

# Apply NODE_SANITIZE to node's own targets only (the consensus subdir scopes
# its own; blst/bls stay clean). One place for the whole node surface.
if (NODE_SANITIZE)
    set(_n2_san -fsanitize=${NODE_SANITIZE} -fno-omit-frame-pointer)
    set(_n2_targets node luxd)
    foreach(_t ${NODE_TESTS})
        list(APPEND _n2_targets ${_t}_test)
    endforeach()
    foreach(_t ${_n2_targets})
        target_compile_options(${_t} PRIVATE ${_n2_san})
        target_link_options(${_t} PRIVATE ${_n2_san})
    endforeach()
endif()
