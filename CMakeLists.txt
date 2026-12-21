cmake_minimum_required(VERSION 3.20)
project(zk_guardian VERSION 0.11.0 LANGUAGES CXX)

# ---------------------------------------------------------------------------
# Language standard
# ---------------------------------------------------------------------------
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

# ---------------------------------------------------------------------------
# libsodium discovery (portable)
#   1. vcpkg            -> find_package(unofficial-sodium CONFIG)
#   2. pkg-config       -> apt (libsodium-dev), Homebrew (libsodium)
#   3. manual fallback  -> set SODIUM_ROOT=/path/to/libsodium
# All paths produce one imported target: zkg::sodium
# ---------------------------------------------------------------------------
find_package(unofficial-sodium CONFIG QUIET)
if(unofficial-sodium_FOUND)
  add_library(zkg_sodium INTERFACE)
  target_link_libraries(zkg_sodium INTERFACE unofficial-sodium::sodium)
  add_library(zkg::sodium ALIAS zkg_sodium)
  message(STATUS "libsodium: found via vcpkg (unofficial-sodium)")
else()
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(SODIUM QUIET IMPORTED_TARGET libsodium>=1.0.18)
  endif()
  if(SODIUM_FOUND)
    add_library(zkg_sodium INTERFACE)
    target_link_libraries(zkg_sodium INTERFACE PkgConfig::SODIUM)
    add_library(zkg::sodium ALIAS zkg_sodium)
    message(STATUS "libsodium: found via pkg-config (${SODIUM_VERSION})")
  else()
    find_path(SODIUM_INCLUDE_DIR sodium.h
      HINTS ${SODIUM_ROOT} ENV SODIUM_ROOT
      PATH_SUFFIXES include)
    find_library(SODIUM_LIBRARY NAMES sodium libsodium
      HINTS ${SODIUM_ROOT} ENV SODIUM_ROOT
      PATH_SUFFIXES lib lib64 x64/Release/v143/static)
    if(NOT SODIUM_INCLUDE_DIR OR NOT SODIUM_LIBRARY)
      message(FATAL_ERROR
        "libsodium not found.\n"
        "  Ubuntu/Debian : sudo apt install libsodium-dev pkg-config\n"
        "  macOS         : brew install libsodium pkg-config\n"
        "  Windows       : vcpkg install libsodium:x64-windows and pass\n"
        "                  -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake\n"
        "  Manual        : -DSODIUM_ROOT=<install prefix>")
    endif()
    add_library(zkg_sodium INTERFACE)
    target_include_directories(zkg_sodium INTERFACE ${SODIUM_INCLUDE_DIR})
    target_link_libraries(zkg_sodium INTERFACE ${SODIUM_LIBRARY})
    if(MSVC AND SODIUM_LIBRARY MATCHES "static")
      target_compile_definitions(zkg_sodium INTERFACE SODIUM_STATIC)
    endif()
    add_library(zkg::sodium ALIAS zkg_sodium)
    message(STATUS "libsodium: found manually (${SODIUM_LIBRARY})")
  endif()
endif()

# ---------------------------------------------------------------------------
# libsecp256k1 (Bitcoin + Ethereum keys). Needs the schnorrsig, extrakeys and
# recovery modules.
#   vcpkg     : vcpkg install "secp256k1[recovery]:x64-windows"
#   apt       : sudo apt install libsecp256k1-dev
#   Homebrew  : brew install secp256k1
# All paths produce one target: zkg::secp256k1
# ---------------------------------------------------------------------------
find_package(libsecp256k1 CONFIG QUIET)
add_library(zkg_secp256k1 INTERFACE)
if(TARGET libsecp256k1::secp256k1)
  target_link_libraries(zkg_secp256k1 INTERFACE libsecp256k1::secp256k1)
  message(STATUS "libsecp256k1: found via CMake config (vcpkg/upstream)")
else()
  if(PkgConfig_FOUND)
    pkg_check_modules(SECP256K1 QUIET IMPORTED_TARGET libsecp256k1)
  endif()
  if(SECP256K1_FOUND)
    target_link_libraries(zkg_secp256k1 INTERFACE PkgConfig::SECP256K1)
    message(STATUS "libsecp256k1: found via pkg-config (${SECP256K1_VERSION})")
  else()
    find_path(SECP256K1_INCLUDE_DIR secp256k1_schnorrsig.h HINTS ${SECP256K1_ROOT} ENV SECP256K1_ROOT
              PATH_SUFFIXES include)
    find_library(SECP256K1_LIBRARY NAMES secp256k1 libsecp256k1 HINTS ${SECP256K1_ROOT} ENV SECP256K1_ROOT
                 PATH_SUFFIXES lib lib64)
    if(NOT SECP256K1_INCLUDE_DIR OR NOT SECP256K1_LIBRARY)
      message(FATAL_ERROR
        "libsecp256k1 not found.\n"
        "  Windows (vcpkg): vcpkg install \"secp256k1[recovery]:x64-windows\"\n"
        "  Ubuntu/Debian  : sudo apt install libsecp256k1-dev\n"
        "  macOS          : brew install secp256k1\n"
        "  Manual         : -DSECP256K1_ROOT=<install prefix>")
    endif()
    target_include_directories(zkg_secp256k1 INTERFACE ${SECP256K1_INCLUDE_DIR})
    target_link_libraries(zkg_secp256k1 INTERFACE ${SECP256K1_LIBRARY})
    message(STATUS "libsecp256k1: found manually (${SECP256K1_LIBRARY})")
  endif()
endif()
add_library(zkg::secp256k1 ALIAS zkg_secp256k1)

find_package(Threads REQUIRED)

# ---------------------------------------------------------------------------
# Warnings
# ---------------------------------------------------------------------------
add_library(zkg_warnings INTERFACE)
if(MSVC)
  target_compile_options(zkg_warnings INTERFACE /W4 /permissive- /utf-8 /EHsc)
  target_compile_definitions(zkg_warnings INTERFACE NOMINMAX WIN32_LEAN_AND_MEAN
                                                    _CRT_SECURE_NO_WARNINGS)
else()
  target_compile_options(zkg_warnings INTERFACE -Wall -Wextra -Wpedantic
                                                -Wshadow -Wconversion -Wno-sign-conversion)
endif()

# ---------------------------------------------------------------------------
# Part 1: core cryptography (Shamir over GF(2^8) + sealed shards)
# ---------------------------------------------------------------------------
add_library(zkg_core
  src/shamir.cpp
  src/shard_vault.cpp)
target_include_directories(zkg_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(zkg_core PUBLIC zkg::sodium PRIVATE zkg_warnings)

# ---------------------------------------------------------------------------
# Part 2: identity commitment / nullifier / ZK verifier boundary
# ---------------------------------------------------------------------------
add_library(zkg_identity src/zk_identity.cpp src/zk_dleq.cpp)
target_link_libraries(zkg_identity PUBLIC zkg_core Threads::Threads PRIVATE zkg_warnings)

# ---------------------------------------------------------------------------
# Part 3: wire protocol, loopback guardian network, regtest wallet boundary
# ---------------------------------------------------------------------------
add_library(zkg_network
  src/protocol.cpp
  src/guardian_node.cpp
  src/regtest_wallet.cpp)
target_link_libraries(zkg_network PUBLIC zkg_identity Threads::Threads PRIVATE zkg_warnings)
if(WIN32)
  target_link_libraries(zkg_network PUBLIC ws2_32)
endif()

# ---------------------------------------------------------------------------
# Chain-agnostic layer: BIP-39 secret, HD derivation, Bitcoin/Ethereum/Solana
# ---------------------------------------------------------------------------
option(ZKG_BITCOIN_ONLY "Build Bitcoin support only (no Ethereum or Solana code)" OFF)
set(ZKG_CHAIN_SOURCES src/crypto_util.cpp src/bip39.cpp src/hd.cpp src/passphrase.cpp src/chain_bitcoin.cpp src/chain_recovery.cpp)
if(NOT ZKG_BITCOIN_ONLY)
  list(APPEND ZKG_CHAIN_SOURCES src/chain_ethereum.cpp src/chain_solana.cpp)
endif()
add_library(zkg_chains ${ZKG_CHAIN_SOURCES})
target_link_libraries(zkg_chains PUBLIC zkg_network zkg::secp256k1 PRIVATE zkg_warnings)
if(ZKG_BITCOIN_ONLY)
  target_compile_definitions(zkg_chains PUBLIC ZKG_BITCOIN_ONLY=1)
  message(STATUS "ZK-Guardian: Bitcoin-only build")
endif()

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
enable_testing()

add_executable(test_part1 tests/test_part1.cpp)
target_link_libraries(test_part1 PRIVATE zkg_core zkg_warnings)
add_test(NAME part1 COMMAND test_part1)

add_executable(test_part2 tests/test_part2.cpp)
target_link_libraries(test_part2 PRIVATE zkg_identity zkg_warnings)
add_test(NAME part2 COMMAND test_part2)

add_executable(test_part3 tests/test_part3.cpp)
target_link_libraries(test_part3 PRIVATE zkg_network zkg_warnings)
add_test(NAME part3 COMMAND test_part3)

add_executable(test_part4 tests/test_part4.cpp)
target_link_libraries(test_part4 PRIVATE zkg_identity zkg_warnings)
add_test(NAME part4 COMMAND test_part4)

add_executable(test_part5 tests/test_part5.cpp)
target_link_libraries(test_part5 PRIVATE zkg_chains zkg_warnings)
add_test(NAME part5 COMMAND test_part5)

add_executable(test_part6 tests/test_part6.cpp)
target_link_libraries(test_part6 PRIVATE zkg_chains zkg_warnings)
add_test(NAME part6 COMMAND test_part6)

add_executable(test_part7 tests/test_part7.cpp)
target_link_libraries(test_part7 PRIVATE zkg_network zkg_warnings)
add_test(NAME part7 COMMAND test_part7)

add_executable(test_part8 tests/test_part8.cpp)
target_link_libraries(test_part8 PRIVATE zkg_chains zkg_warnings)
add_test(NAME part8 COMMAND test_part8)

# Live Bitcoin Core regtest test: skipped (exit 0) unless ZKG_RPC_PORT is set.
add_executable(test_regtest_live tests/test_regtest_live.cpp)
target_link_libraries(test_regtest_live PRIVATE zkg_chains zkg_warnings)
add_test(NAME regtest_live COMMAND test_regtest_live)

# ---------------------------------------------------------------------------
# Interactive simulator (self-contained: simulated account, loopback guardians)
# ---------------------------------------------------------------------------
add_executable(zkg_cli tools/zkg_cli.cpp)
target_link_libraries(zkg_cli PRIVATE zkg_chains zkg_warnings)
add_test(NAME cli_demo COMMAND zkg_cli --auto --no-color)

# "What does a thief actually get?" demonstration (throwaway secret; prints fingerprints only)
add_executable(zkg_theft_demo tools/zkg_theft_demo.cpp)
target_link_libraries(zkg_theft_demo PRIVATE zkg_network zkg_warnings)
add_test(NAME theft_demo COMMAND zkg_theft_demo)

# Cross-check tool: verifies another implementation's proofs, sealed shards,
# shares and addresses against this reference (used by the web app tests).
add_executable(zkg_xcheck tools/zkg_xcheck.cpp)
target_link_libraries(zkg_xcheck PRIVATE zkg_chains zkg_identity zkg_core zkg_warnings)
