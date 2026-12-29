cmake_minimum_required(VERSION 3.25)

# Standalone optional source-only research; never a default/product subbuild.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" SPLIT16_SOURCE)
file(REAL_PATH "${SPLIT16_SOURCE}/../../.." SPLIT16_REPO)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" SPLIT16_BINARY)
cmake_path(IS_PREFIX SPLIT16_REPO "${SPLIT16_BINARY}" NORMALIZE SPLIT16_INSIDE)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL SPLIT16_SOURCE
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL SPLIT16_BINARY
   OR SPLIT16_INSIDE)
  message(FATAL_ERROR "Select a canonical standalone external research build.")
endif()

project(FlitzRamSplit16PredecessorResearch LANGUAGES CXX)

option(FLITZ_RAM_ENABLE_SPLIT16_PREDECESSOR_DEV
       "Enable the separate portable split16 rank bridge witness" OFF)
option(FLITZ_RAM_SPLIT16_PREDECESSOR_SANITIZERS
       "Use the separate ASan/UBSan witness profile" OFF)

if(NOT FLITZ_RAM_ENABLE_SPLIT16_PREDECESSOR_DEV)
  return()
endif()

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
  message(FATAL_ERROR "Select separate x64 GNU/Linux research tools.")
endif()

# Bind each role to the admitted original source extent and strong identity.
function(split16_require_exact_role NAME EXTENT DIGEST)
  set(ROLE_PATH "${SPLIT16_REPO}/${NAME}")
  file(REAL_PATH "${ROLE_PATH}" ROLE_CANONICAL)
  if(NOT ROLE_CANONICAL STREQUAL ROLE_PATH
     OR IS_SYMLINK "${ROLE_PATH}"
     OR NOT EXISTS "${ROLE_PATH}"
     OR IS_DIRECTORY "${ROLE_PATH}")
    message(FATAL_ERROR "Exact ordinary split16 source role required.")
  endif()
  file(SIZE "${ROLE_PATH}" ROLE_EXTENT)
  file(SHA256 "${ROLE_PATH}" ROLE_DIGEST)
  if(NOT ROLE_EXTENT EQUAL EXTENT OR NOT ROLE_DIGEST STREQUAL DIGEST)
    message(FATAL_ERROR "Split16 source changed; requalification is required.")
  endif()
endfunction()

split16_require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp"
  22230 "cf21ef973b481e3ff59ebf24a4a97cfc4a92f23048836ea511fb22c6e8df673b"
)
split16_require_exact_role(
  "research/tile_rank/tile_dispatch_ledger.hpp"
  11433 "734f9ed05146621f1cbffc482e6425c4959ba97a4dfc7489b539768fbe4fe842"
)
split16_require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp"
  4031 "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d"
)
split16_require_exact_role(
  "research/common_cpu_block/owned_stable_radix_predecessor.hpp"
  8288 "cb4f02b55e9cf9c4e6a88be9629e2634ddb11e3a2297ff1b56ae14e6b86f7677"
)
split16_require_exact_role(
  "research/tile_rank/split16_predecessor_bridge.hpp"
  20205 "b4908522d324ffdf0c725349a477ae4344529fb775ed0c37d951cb8fe6a9a91f"
)
split16_require_exact_role(
  "research/tile_rank/split16_predecessor_bridge_tests.cpp"
  44163 "b7c779c6703308381bd647102a290a75eb04c9d053f81579f7fe919b46140e35"
)

# Both targets use the same exact independent prior CPU comparison closure.
function(split16_add_witness TARGET)
  add_executable(
    ${TARGET}
    "${SPLIT16_REPO}/research/tile_rank/split16_predecessor_bridge_tests.cpp"
  )
  target_include_directories(
    ${TARGET} PRIVATE
    "${SPLIT16_REPO}/research/private_app_cpu/owned_clean_phrase"
  )
  target_compile_features(${TARGET} PRIVATE cxx_std_20)
  set_target_properties(${TARGET} PROPERTIES CXX_EXTENSIONS OFF)
  target_compile_options(
    ${TARGET} PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
    -Werror -fno-lto
  )
  if(FLITZ_RAM_SPLIT16_PREDECESSOR_SANITIZERS)
    target_compile_options(
      ${TARGET} PRIVATE
      -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie
    )
    target_link_options(${TARGET} PRIVATE -fsanitize=address,undefined -no-pie)
  else()
    target_compile_options(${TARGET} PRIVATE -O2)
  endif()
endfunction()

split16_add_witness(flitz_ram_split16_bridge_normal)
split16_add_witness(flitz_ram_split16_bridge_probe)
target_compile_definitions(
  flitz_ram_split16_bridge_probe PRIVATE
  FLITZ_RAM_SPLIT16_RANK_BRIDGE_TEST_PROBE=1
)

enable_testing()
add_test(
  NAME split16_bridge_normal COMMAND flitz_ram_split16_bridge_normal
)
add_test(
  NAME split16_bridge_probe COMMAND flitz_ram_split16_bridge_probe
)
set_tests_properties(split16_bridge_normal split16_bridge_probe PROPERTIES
  TIMEOUT 300)
if(FLITZ_RAM_SPLIT16_PREDECESSOR_SANITIZERS)
  set_tests_properties(
    split16_bridge_normal split16_bridge_probe PROPERTIES ENVIRONMENT
    "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1;UBSAN_OPTIONS=halt_on_error=1"
  )
endif()
