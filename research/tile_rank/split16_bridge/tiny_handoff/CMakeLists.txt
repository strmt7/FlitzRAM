cmake_minimum_required(VERSION 3.25)

# Standalone optional portable witness; never a default/product subbuild.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" TINY_SOURCE)
file(REAL_PATH "${TINY_SOURCE}/../../../.." TINY_REPO)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" TINY_BINARY)
cmake_path(IS_PREFIX TINY_REPO "${TINY_BINARY}" NORMALIZE TINY_INSIDE)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL TINY_SOURCE
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL TINY_BINARY
   OR TINY_INSIDE)
  message(FATAL_ERROR "Select a canonical standalone external research build.")
endif()

project(FlitzRamSplit16TinyPortableResearch LANGUAGES CXX)

option(FLITZ_RAM_ENABLE_SPLIT16_TINY_HANDOFF_DEV
       "Enable the separate portable fixed tiny handoff witness" OFF)
option(FLITZ_RAM_SPLIT16_TINY_HANDOFF_SANITIZERS
       "Use the separate ASan/UBSan witness profile" OFF)

if(NOT FLITZ_RAM_ENABLE_SPLIT16_TINY_HANDOFF_DEV)
  return()
endif()

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
  message(FATAL_ERROR "Select separate x64 GNU/Linux research tools.")
endif()

# Bind all eight roles to the exact independently qualified source identities.
function(tiny_require_exact_role NAME EXTENT DIGEST)
  set(ROLE_PATH "${TINY_REPO}/${NAME}")
  file(REAL_PATH "${ROLE_PATH}" ROLE_CANONICAL)
  if(NOT ROLE_CANONICAL STREQUAL ROLE_PATH
     OR IS_SYMLINK "${ROLE_PATH}"
     OR NOT EXISTS "${ROLE_PATH}"
     OR IS_DIRECTORY "${ROLE_PATH}")
    message(FATAL_ERROR "Exact ordinary tiny handoff source role required.")
  endif()
  file(SIZE "${ROLE_PATH}" ROLE_EXTENT)
  file(SHA256 "${ROLE_PATH}" ROLE_DIGEST)
  if(NOT ROLE_EXTENT EQUAL EXTENT OR NOT ROLE_DIGEST STREQUAL DIGEST)
    message(FATAL_ERROR
      "Tiny handoff source changed; requalification required.")
  endif()
endfunction()

tiny_require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp"
  22230 "cf21ef973b481e3ff59ebf24a4a97cfc4a92f23048836ea511fb22c6e8df673b"
)
tiny_require_exact_role(
  "research/tile_rank/tile_dispatch_ledger.hpp"
  11433 "734f9ed05146621f1cbffc482e6425c4959ba97a4dfc7489b539768fbe4fe842"
)
tiny_require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp"
  4031 "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d"
)
tiny_require_exact_role(
  "research/common_cpu_block/owned_stable_radix_predecessor.hpp"
  8288 "cb4f02b55e9cf9c4e6a88be9629e2634ddb11e3a2297ff1b56ae14e6b86f7677"
)
tiny_require_exact_role(
  "research/tile_rank/hardware_r7c/tile_r7c_fixture.hpp"
  9179 "85e2eeea304c79f7b4bc4187e57f14a17150fb5808095ff19fb540a206371b18"
)
tiny_require_exact_role(
  "research/tile_rank/split16_predecessor_bridge.hpp"
  20205 "b4908522d324ffdf0c725349a477ae4344529fb775ed0c37d951cb8fe6a9a91f"
)
tiny_require_exact_role(
  "research/tile_rank/split16_bridge/split16_tiny_handoff.hpp"
  29962 "78151346df0ceee893e79f69ea24e840addc645da1393f0b433fd9703edefcaa"
)
tiny_require_exact_role(
  "research/tile_rank/split16_bridge/split16_tiny_handoff_tests.cpp"
  28743 "352d2dceb1886ed1917b72b892d60f9c5e25f9eafaa794fc7182abbf0c8b7a1c"
)

set(TINY_BRANCH "${TINY_REPO}/research/tile_rank/split16_bridge")

# Each width is a separate process, with identical held source closure.
function(tiny_add_witness TARGET WIDTH)
  add_executable(
    ${TARGET}
    "${TINY_BRANCH}/split16_tiny_handoff_tests.cpp"
  )
  target_include_directories(
    ${TARGET} PRIVATE
    "${TINY_REPO}/research/private_app_cpu/owned_clean_phrase"
  )
  target_compile_features(${TARGET} PRIVATE cxx_std_20)
  set_target_properties(${TARGET} PROPERTIES CXX_EXTENSIONS OFF)
  target_compile_definitions(${TARGET} PRIVATE FLITZ_TINY_WIDTH=${WIDTH})
  target_compile_options(
    ${TARGET} PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
    -Werror -fno-lto
  )
  if(FLITZ_RAM_SPLIT16_TINY_HANDOFF_SANITIZERS)
    target_compile_options(
      ${TARGET} PRIVATE
      -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie
    )
    target_link_options(${TARGET} PRIVATE -fsanitize=address,undefined -no-pie)
  else()
    target_compile_options(${TARGET} PRIVATE -O2)
  endif()
endfunction()

tiny_add_witness(flitz_ram_split16_tiny128 128)
tiny_add_witness(flitz_ram_split16_tiny256 256)

enable_testing()
add_test(NAME split16_tiny128 COMMAND flitz_ram_split16_tiny128)
add_test(NAME split16_tiny256 COMMAND flitz_ram_split16_tiny256)
set_tests_properties(split16_tiny128 split16_tiny256 PROPERTIES TIMEOUT 300)
if(FLITZ_RAM_SPLIT16_TINY_HANDOFF_SANITIZERS)
  set_tests_properties(
    split16_tiny128 split16_tiny256 PROPERTIES ENVIRONMENT
    "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1;UBSAN_OPTIONS=halt_on_error=1"
  )
endif()
