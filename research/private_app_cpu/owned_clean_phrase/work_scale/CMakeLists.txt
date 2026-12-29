cmake_minimum_required(VERSION 3.25)

# Standalone work-scale witness; no product or default-target registration.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" WORK_SCALE_SOURCE)
file(REAL_PATH "${WORK_SCALE_SOURCE}/../../../.." WORK_SCALE_REPO)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" WORK_SCALE_BINARY)
cmake_path(
  IS_PREFIX WORK_SCALE_REPO "${WORK_SCALE_BINARY}" NORMALIZE WORK_SCALE_INSIDE
)
cmake_path(
  IS_PREFIX WORK_SCALE_BINARY "${WORK_SCALE_REPO}" NORMALIZE WORK_SCALE_ANCESTOR
)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL WORK_SCALE_SOURCE
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL WORK_SCALE_BINARY
   OR WORK_SCALE_INSIDE OR WORK_SCALE_ANCESTOR)
  message(FATAL_ERROR "Select a canonical standalone external research build.")
endif()

option(FLITZ_RAM_ENABLE_ENTROPY_PROXY_WORK_SCALE_DEV
       "Enable the separate portable work-scale witness" OFF)
option(FLITZ_RAM_ENTROPY_PROXY_WORK_SCALE_SANITIZERS
       "Use the separate ASan/UBSan witness profile" OFF)

if(NOT FLITZ_RAM_ENABLE_ENTROPY_PROXY_WORK_SCALE_DEV)
  project(FlitzRamEntropyProxyWorkScaleResearch LANGUAGES NONE)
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

project(FlitzRamEntropyProxyWorkScaleResearch LANGUAGES NONE)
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

set(WORK_SCALE_REL "research/private_app_cpu/owned_clean_phrase")

# Bind the complete exact seven-role witness before target registration.
function(work_scale_require_exact_role NAME EXTENT DIGEST)
  set(ROLE_PATH "${WORK_SCALE_REPO}/${WORK_SCALE_REL}/${NAME}")
  file(REAL_PATH "${ROLE_PATH}" ROLE_CANONICAL)
  if(NOT ROLE_CANONICAL STREQUAL ROLE_PATH
     OR IS_SYMLINK "${ROLE_PATH}"
     OR NOT EXISTS "${ROLE_PATH}"
     OR IS_DIRECTORY "${ROLE_PATH}")
    message(FATAL_ERROR "Exact ordinary work-scale source role required.")
  endif()
  file(SIZE "${ROLE_PATH}" ROLE_EXTENT)
  file(SHA256 "${ROLE_PATH}" ROLE_DIGEST)
  if(NOT ROLE_EXTENT EQUAL EXTENT OR NOT ROLE_DIGEST STREQUAL DIGEST)
    message(FATAL_ERROR "Work-scale source changed; requalification required.")
  endif()
endfunction()

work_scale_require_exact_role(
  "owned_entropy_proxy_monotone.hpp"
  9080 "e6420ec64813649fd5ef1f2c70030050ccacd02bc1d0fad17cc6d5089db37f4e"
)
work_scale_require_exact_role(
  "owned_entropy_proxy_plan.hpp"
  13530 "a0d2b2c89f465689cebf50625d20c14e1e0d1bbb7545f50f464504b6326a1522"
)
work_scale_require_exact_role(
  "owned_entropy_proxy_plan_oracle.hpp"
  12681 "c52d2a93e5ff8da48b00a3b0aed770e957d3cc8936785c1d080b2ef0958b4d45"
)
work_scale_require_exact_role(
  "owned_entropy_proxy_work_scale.hpp"
  3241 "36f6f51f31eff9302e7787b1244e77dfb74bfbbc41081f5782987e0a7a981a26"
)
work_scale_require_exact_role(
  "owned_entropy_proxy_work_scale_tests.cpp"
  78448 "6dc532f095fc79f1da7169c2cece911574fab8bc2d9b1a044127538d78d02fc1"
)
work_scale_require_exact_role(
  "owned_phrase_primitives.hpp"
  22230 "cf21ef973b481e3ff59ebf24a4a97cfc4a92f23048836ea511fb22c6e8df673b"
)
work_scale_require_exact_role(
  "owned_v2_sha256.hpp"
  4031 "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d"
)

set(WORK_SCALE_BRANCH "${WORK_SCALE_REPO}/${WORK_SCALE_REL}")
add_executable(
  flitz_ram_entropy_proxy_work_scale
  "${WORK_SCALE_BRANCH}/owned_entropy_proxy_work_scale_tests.cpp"
)
target_compile_features(flitz_ram_entropy_proxy_work_scale PRIVATE cxx_std_20)
set_target_properties(flitz_ram_entropy_proxy_work_scale PROPERTIES
                      CXX_EXTENSIONS OFF)
target_compile_options(
  flitz_ram_entropy_proxy_work_scale PRIVATE
  -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
  -Werror -fno-lto
)
if(FLITZ_RAM_ENTROPY_PROXY_WORK_SCALE_SANITIZERS)
  target_compile_options(
    flitz_ram_entropy_proxy_work_scale PRIVATE
    -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie
  )
  target_link_options(
    flitz_ram_entropy_proxy_work_scale PRIVATE
    -fsanitize=address,undefined -no-pie
  )
else()
  target_compile_options(flitz_ram_entropy_proxy_work_scale PRIVATE -O2)
endif()

enable_testing()
add_test(NAME entropy_proxy_work_scale
         COMMAND flitz_ram_entropy_proxy_work_scale)
set_tests_properties(entropy_proxy_work_scale PROPERTIES TIMEOUT 300)
if(FLITZ_RAM_ENTROPY_PROXY_WORK_SCALE_SANITIZERS)
  set_tests_properties(
    entropy_proxy_work_scale PROPERTIES ENVIRONMENT
    "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1;UBSAN_OPTIONS=halt_on_error=1"
  )
endif()
