cmake_minimum_required(VERSION 3.25)

# Standalone invented fixed-two file-owner witness; no product registration.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" FILE_OWNER_SOURCE)
file(REAL_PATH "${FILE_OWNER_SOURCE}/../../../.." FILE_OWNER_REPO)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" FILE_OWNER_BINARY)
cmake_path(
  IS_PREFIX FILE_OWNER_REPO "${FILE_OWNER_BINARY}" NORMALIZE FILE_OWNER_INSIDE
)
cmake_path(
  IS_PREFIX FILE_OWNER_BINARY "${FILE_OWNER_REPO}" NORMALIZE FILE_OWNER_ANCESTOR
)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL FILE_OWNER_SOURCE
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL FILE_OWNER_BINARY
   OR FILE_OWNER_INSIDE OR FILE_OWNER_ANCESTOR)
  message(FATAL_ERROR "Select a canonical standalone external research build.")
endif()

option(FLITZ_RAM_ENABLE_FIXED2_FILE_OWNER_DEV
       "Enable the separate portable fixed-two file-owner witness" OFF)
option(FLITZ_RAM_FIXED2_FILE_OWNER_SANITIZERS
       "Use the separate ASan/UBSan witness profile" OFF)

if(NOT FLITZ_RAM_ENABLE_FIXED2_FILE_OWNER_DEV)
  project(FlitzRamFixed2FileOwnerResearch LANGUAGES NONE)
  return()
endif()

# Require the explicitly selected, separately admitted tools before discovery.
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

project(FlitzRamFixed2FileOwnerResearch LANGUAGES NONE)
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

set(FILE_OWNER_REL "research/tile_rank/authority/file_owner")
set(FILE_OWNER_SHA_REL "research/private_app_cpu/owned_clean_phrase")

# Bind the complete exact four-role witness before target registration.
function(file_owner_require_exact_role RELATIVE NAME EXTENT DIGEST)
  set(ROLE_PATH "${FILE_OWNER_REPO}/${RELATIVE}/${NAME}")
  file(REAL_PATH "${ROLE_PATH}" ROLE_CANONICAL)
  if(NOT ROLE_CANONICAL STREQUAL ROLE_PATH
     OR IS_SYMLINK "${ROLE_PATH}"
     OR NOT EXISTS "${ROLE_PATH}"
     OR IS_DIRECTORY "${ROLE_PATH}")
    message(FATAL_ERROR "Exact ordinary file-owner source role required.")
  endif()
  file(SIZE "${ROLE_PATH}" ROLE_EXTENT)
  file(SHA256 "${ROLE_PATH}" ROLE_DIGEST)
  if(NOT ROLE_EXTENT EQUAL EXTENT OR NOT ROLE_DIGEST STREQUAL DIGEST)
    message(FATAL_ERROR "File-owner source changed; requalification required.")
  endif()
endfunction()

file_owner_require_exact_role(
  "${FILE_OWNER_REL}" "file_owner.hpp"
  16640 "58b73e40918e7f1236f2e861a521d0a859cf747a8f16a68ef0cb8af519a17305"
)
file_owner_require_exact_role(
  "${FILE_OWNER_REL}" "fixture.hpp"
  19031 "efe3ff96e1e9b3616271cdf041a5b25561e59d74a2b41f34be44f25a0d43b870"
)
file_owner_require_exact_role(
  "${FILE_OWNER_REL}" "file_owner_contract_tests.cpp"
  11059 "401d072b97106d0de2e51be8583de2fb51686adc029f1c4da96a5a51c294a3f1"
)
file_owner_require_exact_role(
  "${FILE_OWNER_SHA_REL}" "owned_v2_sha256.hpp"
  4031 "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d"
)

add_executable(
  flitz_ram_fixed2_file_owner
  "${FILE_OWNER_SOURCE}/file_owner_contract_tests.cpp"
)
target_include_directories(
  flitz_ram_fixed2_file_owner PRIVATE
  "${FILE_OWNER_REPO}/${FILE_OWNER_SHA_REL}"
)
target_compile_features(flitz_ram_fixed2_file_owner PRIVATE cxx_std_20)
set_target_properties(flitz_ram_fixed2_file_owner PROPERTIES CXX_EXTENSIONS OFF)
target_compile_options(
  flitz_ram_fixed2_file_owner PRIVATE
  -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
  -Werror -fno-lto
)
if(FLITZ_RAM_FIXED2_FILE_OWNER_SANITIZERS)
  target_compile_options(
    flitz_ram_fixed2_file_owner PRIVATE
    -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie
  )
  target_link_options(
    flitz_ram_fixed2_file_owner PRIVATE
    -fsanitize=address,undefined -no-pie
  )
else()
  target_compile_options(flitz_ram_fixed2_file_owner PRIVATE -O2)
endif()

enable_testing()
add_test(NAME fixed2_file_owner_contract COMMAND flitz_ram_fixed2_file_owner)
set_tests_properties(fixed2_file_owner_contract PROPERTIES TIMEOUT 300)
if(FLITZ_RAM_FIXED2_FILE_OWNER_SANITIZERS)
  set_tests_properties(
    fixed2_file_owner_contract PROPERTIES ENVIRONMENT
    "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1;UBSAN_OPTIONS=halt_on_error=1"
  )
endif()
