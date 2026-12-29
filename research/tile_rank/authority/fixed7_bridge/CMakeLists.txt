cmake_minimum_required(VERSION 3.25)

# Standalone optional fixed-seven portable owner witness. No product or
# maintained native target registers or links this private test.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" FIXED7_SOURCE)
file(REAL_PATH "${FIXED7_SOURCE}/../../../.." FIXED7_REPO)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" FIXED7_BINARY)
cmake_path(IS_PREFIX FIXED7_REPO "${FIXED7_BINARY}" NORMALIZE FIXED7_INSIDE)
cmake_path(IS_PREFIX FIXED7_BINARY "${FIXED7_REPO}" NORMALIZE FIXED7_ANCESTOR)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL FIXED7_SOURCE
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL FIXED7_BINARY
   OR FIXED7_INSIDE OR FIXED7_ANCESTOR)
  message(FATAL_ERROR "Select a canonical standalone external research build.")
endif()

# Refuse explicitly supplied project/toolchain injections even when disabled.
# The separate physical launcher must also prove a fresh external cache.
if(NOT "${CMAKE_TOOLCHAIN_FILE}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_INCLUDE}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_INCLUDE_BEFORE}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_TOP_LEVEL_INCLUDES}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_FlitzRamFixed7BridgeResearch_INCLUDE}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_FlitzRamFixed7BridgeResearch_INCLUDE_BEFORE}" STREQUAL ""
   OR NOT "${CMAKE_USER_MAKE_RULES_OVERRIDE}" STREQUAL ""
   OR NOT "${CMAKE_USER_MAKE_RULES_OVERRIDE_CXX}" STREQUAL ""
   OR NOT "${CMAKE_MODULE_PATH}" STREQUAL ""
   OR NOT "${CMAKE_CXX_COMPILER_LAUNCHER}" STREQUAL ""
   OR NOT "${CMAKE_CXX_LINKER_LAUNCHER}" STREQUAL "")
  message(FATAL_ERROR "No supplied project or toolchain injection is admitted.")
endif()

option(FLITZ_RAM_ENABLE_FIXED7_BRIDGE_DEV
       "Enable the separate portable fixed-seven ownership witness" OFF)
option(FLITZ_RAM_FIXED7_BRIDGE_SANITIZERS
       "Use the separate ASan/UBSan witness profile" OFF)

if(NOT FLITZ_RAM_ENABLE_FIXED7_BRIDGE_DEV)
  project(FlitzRamFixed7BridgeResearch LANGUAGES NONE)
  return()
endif()

# A separately admitted physical launcher must bind the tool and source
# identities and forbid injected environment/cache/project scripts.
if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_GENERATOR STREQUAL "Ninja"
   OR NOT "${CMAKE_GENERATOR_PLATFORM}" STREQUAL ""
   OR NOT "${CMAKE_GENERATOR_TOOLSET}" STREQUAL "")
  message(FATAL_ERROR "Select the exact GNU/Linux Ninja research route.")
endif()
foreach(ROLE_NAME IN ITEMS
        CMAKE_CXX_COMPILER CMAKE_MAKE_PROGRAM CMAKE_LINKER
        CMAKE_AR CMAKE_RANLIB)
  if(NOT IS_ABSOLUTE "${${ROLE_NAME}}")
    message(FATAL_ERROR "Explicit absolute admitted tool path required.")
  endif()
  file(REAL_PATH "${${ROLE_NAME}}" ROLE_CANONICAL)
  if(NOT ROLE_CANONICAL STREQUAL "${${ROLE_NAME}}"
     OR IS_SYMLINK "${${ROLE_NAME}}"
     OR NOT EXISTS "${${ROLE_NAME}}"
     OR IS_DIRECTORY "${${ROLE_NAME}}")
    message(FATAL_ERROR "Exact canonical ordinary tool path required.")
  endif()
endforeach()

project(FlitzRamFixed7BridgeResearch LANGUAGES NONE)
enable_language(CXX)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
   OR NOT CMAKE_CXX_COMPILER_VERSION VERSION_EQUAL "14.2.0"
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$"
   OR CMAKE_CROSSCOMPILING OR CMAKE_CONFIGURATION_TYPES
   OR NOT CMAKE_BUILD_TYPE STREQUAL ""
   OR NOT CMAKE_CXX_FLAGS STREQUAL "" OR NOT CMAKE_EXE_LINKER_FLAGS STREQUAL ""
   OR CMAKE_INTERPROCEDURAL_OPTIMIZATION)
  message(FATAL_ERROR "Select separate exact x64 GNU/Linux research tools.")
endif()

# Bind every exact source role before registering the sole invented witness.
function(fixed7_require_exact_role NAME EXTENT DIGEST)
  set(ROLE_PATH "${FIXED7_REPO}/${NAME}")
  file(REAL_PATH "${ROLE_PATH}" ROLE_CANONICAL)
  if(NOT ROLE_CANONICAL STREQUAL ROLE_PATH
     OR IS_SYMLINK "${ROLE_PATH}"
     OR NOT EXISTS "${ROLE_PATH}"
     OR IS_DIRECTORY "${ROLE_PATH}")
    message(FATAL_ERROR "Exact ordinary fixed-seven source role required.")
  endif()
  file(SIZE "${ROLE_PATH}" ROLE_EXTENT)
  file(SHA256 "${ROLE_PATH}" ROLE_DIGEST)
  if(NOT ROLE_EXTENT EQUAL EXTENT OR NOT ROLE_DIGEST STREQUAL DIGEST)
    message(FATAL_ERROR "Fixed-seven source changed; requalification required.")
  endif()
endfunction()

set(FIXED7_REL "research/tile_rank/authority/fixed7_bridge")
set(FIXED7_FILE_OWNER_REL "research/tile_rank/authority/file_owner")
set(FIXED7_SHA_REL "research/private_app_cpu/owned_clean_phrase")

fixed7_require_exact_role(
  "${FIXED7_FILE_OWNER_REL}/file_owner.hpp"
  16640 "58b73e40918e7f1236f2e861a521d0a859cf747a8f16a68ef0cb8af519a17305"
)
fixed7_require_exact_role(
  "${FIXED7_REL}/fixed7_acl_shape.hpp"
  9555 "57ca35dd720da0d483b6bd7425ed87b0d3ae5e2d5c214d36587ad9851c7aa7b4"
)
fixed7_require_exact_role(
  "${FIXED7_REL}/fixed7_bytes_sha.hpp"
  2006 "abe57247b45742b636f7f7c5adc2548a17ac1e9d0ff1383a5f8b82f7c2f02457"
)
fixed7_require_exact_role(
  "${FIXED7_REL}/fixed7_contract_tests.cpp"
  20004 "d53d4c56e6c88fc097229bc537f8592230c61c4028670ae394e0f25b83cca443"
)
fixed7_require_exact_role(
  "${FIXED7_REL}/fixed7_fake_ops.hpp"
  17084 "647a94a9409abd7d40b5612d7e7f678bbe3afc219f1fc7261cc6585f3285e522"
)
fixed7_require_exact_role(
  "${FIXED7_REL}/fixed7_fixture_composition.hpp"
  94363 "e3fbe4ead570aedb5f8936cd0063830e78f743c25c4edafcd88ea72063c2f012"
)
fixed7_require_exact_role(
  "${FIXED7_REL}/fixed7_fixture_shapes.hpp"
  72717 "707ccae9c6f786dedba28565561219fbce92a485c7a077fa938316286ade9b0e"
)
fixed7_require_exact_role(
  "${FIXED7_REL}/fixed7_graph.hpp"
  25332 "b607b40cc739baaa06c79d13a40df526de11a77327eab0def6c3c83a6c799054"
)
fixed7_require_exact_role(
  "${FIXED7_REL}/fixed7_ops.hpp"
  5671 "db9fbf48e8f30f46853f4e937960448cd0e06b0dfb1bd58172d0edd86dc27fc6"
)
fixed7_require_exact_role(
  "${FIXED7_REL}/fixed7_shapes.hpp"
  8631 "cdf96cd05e374007bade09fd375d60ba9b9630d7345921b3521b3941adc2a64e"
)
fixed7_require_exact_role(
  "${FIXED7_SHA_REL}/owned_v2_sha256.hpp"
  4031 "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d"
)

add_executable(
  flitz_ram_fixed7_bridge_contract
  "${FIXED7_SOURCE}/fixed7_contract_tests.cpp"
)
target_include_directories(
  flitz_ram_fixed7_bridge_contract PRIVATE
  "${FIXED7_REPO}/${FIXED7_FILE_OWNER_REL}"
  "${FIXED7_REPO}/${FIXED7_SHA_REL}"
)
target_compile_features(flitz_ram_fixed7_bridge_contract PRIVATE cxx_std_20)
set_target_properties(
  flitz_ram_fixed7_bridge_contract PROPERTIES CXX_EXTENSIONS OFF
)
target_compile_options(
  flitz_ram_fixed7_bridge_contract PRIVATE
  -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
  -Werror -fno-lto
)
target_link_options(flitz_ram_fixed7_bridge_contract PRIVATE -fno-lto)
if(FLITZ_RAM_FIXED7_BRIDGE_SANITIZERS)
  target_compile_options(
    flitz_ram_fixed7_bridge_contract PRIVATE
    -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
    -fno-omit-frame-pointer -fno-pie
  )
  target_link_options(
    flitz_ram_fixed7_bridge_contract PRIVATE
    -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
  )
else()
  target_compile_options(flitz_ram_fixed7_bridge_contract PRIVATE -O2)
endif()

enable_testing()
add_test(
  NAME fixed7_bridge_contract COMMAND flitz_ram_fixed7_bridge_contract
)
set_tests_properties(fixed7_bridge_contract PROPERTIES TIMEOUT 300)
if(FLITZ_RAM_FIXED7_BRIDGE_SANITIZERS)
  set_tests_properties(
    fixed7_bridge_contract PROPERTIES TIMEOUT 600
    ENVIRONMENT
    "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1;UBSAN_OPTIONS=halt_on_error=1"
  )
endif()
