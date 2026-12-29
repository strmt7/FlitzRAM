cmake_minimum_required(VERSION 3.25)

# Standalone optional portable witness, never a default/product subbuild.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" MONOTONE_SOURCE)
file(REAL_PATH "${MONOTONE_SOURCE}/../../../.." MONOTONE_REPO)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" MONOTONE_BINARY)
cmake_path(
  IS_PREFIX MONOTONE_REPO "${MONOTONE_BINARY}" NORMALIZE MONOTONE_INSIDE
)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL MONOTONE_SOURCE
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL MONOTONE_BINARY
   OR MONOTONE_INSIDE)
  message(FATAL_ERROR "Select a canonical standalone external research build.")
endif()

project(FlitzRamEntropyProxyMonotoneResearch LANGUAGES NONE)

option(FLITZ_RAM_ENABLE_ENTROPY_PROXY_MONOTONE_DEV
       "Enable the separate portable charged-minima experiment" OFF)
option(FLITZ_RAM_ENTROPY_PROXY_MONOTONE_SANITIZERS
       "Use the separate ASan/UBSan witness profile" OFF)

if(NOT FLITZ_RAM_ENABLE_ENTROPY_PROXY_MONOTONE_DEV)
  return()
endif()

enable_language(CXX)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
  message(FATAL_ERROR "Select separate x64 GNU/Linux research tools.")
endif()

set(MONOTONE_REL "research/private_app_cpu/owned_clean_phrase")

# Bind all seven exact roles used by both independently qualified witnesses.
function(monotone_require_exact_role NAME EXTENT DIGEST)
  set(ROLE_PATH "${MONOTONE_REPO}/${MONOTONE_REL}/${NAME}")
  file(REAL_PATH "${ROLE_PATH}" ROLE_CANONICAL)
  if(NOT ROLE_CANONICAL STREQUAL ROLE_PATH
     OR IS_SYMLINK "${ROLE_PATH}"
     OR NOT EXISTS "${ROLE_PATH}"
     OR IS_DIRECTORY "${ROLE_PATH}")
    message(FATAL_ERROR "Exact ordinary monotone source role required.")
  endif()
  file(SIZE "${ROLE_PATH}" ROLE_EXTENT)
  file(SHA256 "${ROLE_PATH}" ROLE_DIGEST)
  if(NOT ROLE_EXTENT EQUAL EXTENT OR NOT ROLE_DIGEST STREQUAL DIGEST)
    message(FATAL_ERROR "Monotone source changed; requalification required.")
  endif()
endfunction()

monotone_require_exact_role(
  "owned_entropy_proxy_plan.hpp"
  13530 "a0d2b2c89f465689cebf50625d20c14e1e0d1bbb7545f50f464504b6326a1522"
)
monotone_require_exact_role(
  "owned_entropy_proxy_plan_oracle.hpp"
  12681 "c52d2a93e5ff8da48b00a3b0aed770e957d3cc8936785c1d080b2ef0958b4d45"
)
monotone_require_exact_role(
  "owned_entropy_proxy_plan_tests.cpp"
  46348 "9c92dba8cee92c1a48998d977f61408e359027a6763b2c296ab7d0afa2e27316"
)
monotone_require_exact_role(
  "owned_phrase_primitives.hpp"
  22230 "cf21ef973b481e3ff59ebf24a4a97cfc4a92f23048836ea511fb22c6e8df673b"
)
monotone_require_exact_role(
  "owned_v2_sha256.hpp"
  4031 "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d"
)
monotone_require_exact_role(
  "owned_entropy_proxy_monotone.hpp"
  9080 "e6420ec64813649fd5ef1f2c70030050ccacd02bc1d0fad17cc6d5089db37f4e"
)
monotone_require_exact_role(
  "owned_entropy_proxy_monotone_tests.cpp"
  71165 "d337aa043e70f8ab3054717b51422476155954592e0da53ef9e0ee6ac20f2ecd"
)

set(MONOTONE_BRANCH "${MONOTONE_REPO}/${MONOTONE_REL}")

# The original oracle and alternate witness are separate processes.
function(monotone_add_witness TARGET SOURCE)
  add_executable(
    ${TARGET}
    "${MONOTONE_BRANCH}/${SOURCE}"
  )
  target_compile_features(${TARGET} PRIVATE cxx_std_20)
  set_target_properties(${TARGET} PROPERTIES CXX_EXTENSIONS OFF)
  target_compile_options(
    ${TARGET} PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
    -Werror -fno-lto
  )
  if(FLITZ_RAM_ENTROPY_PROXY_MONOTONE_SANITIZERS)
    target_compile_options(
      ${TARGET} PRIVATE
      -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie
    )
    target_link_options(${TARGET} PRIVATE -fsanitize=address,undefined -no-pie)
  else()
    target_compile_options(${TARGET} PRIVATE -O2)
  endif()
endfunction()

monotone_add_witness(flitz_ram_entropy_proxy_original
                     owned_entropy_proxy_plan_tests.cpp)
monotone_add_witness(flitz_ram_entropy_proxy_monotone
                     owned_entropy_proxy_monotone_tests.cpp)

enable_testing()
add_test(NAME entropy_proxy_original COMMAND flitz_ram_entropy_proxy_original)
add_test(NAME entropy_proxy_monotone COMMAND flitz_ram_entropy_proxy_monotone)
set_tests_properties(entropy_proxy_original entropy_proxy_monotone
                     PROPERTIES TIMEOUT 300)
if(FLITZ_RAM_ENTROPY_PROXY_MONOTONE_SANITIZERS)
  set_tests_properties(
    entropy_proxy_original entropy_proxy_monotone PROPERTIES ENVIRONMENT
    "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1;UBSAN_OPTIONS=halt_on_error=1"
  )
endif()
