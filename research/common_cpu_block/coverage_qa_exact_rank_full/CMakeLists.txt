cmake_minimum_required(VERSION 3.25)
# Independent complete exact-rank-full source-coverage QA only. The original standalone exact-rank
# project's GNU/SAN gates and all product/default routes are unchanged.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" source_dir)
file(REAL_PATH "${source_dir}/../../.." repo_root)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" binary_dir)
string(FIND "${binary_dir}/" "${repo_root}/" inside_repo)
string(FIND "${repo_root}/" "${binary_dir}/" contains_repo)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL source_dir
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL binary_dir
   OR inside_repo EQUAL 0 OR contains_repo EQUAL 0
   OR NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_GENERATOR STREQUAL "Ninja"
   OR NOT "${CMAKE_GENERATOR_PLATFORM}" STREQUAL ""
   OR NOT "${CMAKE_GENERATOR_TOOLSET}" STREQUAL ""
   OR NOT IS_ABSOLUTE "${CMAKE_MAKE_PROGRAM}"
   OR NOT IS_ABSOLUTE "${CMAKE_C_COMPILER}"
   OR NOT IS_ABSOLUTE "${CMAKE_CXX_COMPILER}")
  message(FATAL_ERROR "Exact external native coverage QA profile required.")
endif()
option(FLITZ_RAM_ENABLE_GROUPED_EXACT_RANK_FULL_COVERAGE_R0
  "Admit separate complete exact-rank-full coverage QA only" OFF)
if(NOT FLITZ_RAM_ENABLE_GROUPED_EXACT_RANK_FULL_COVERAGE_R0)
  message(FATAL_ERROR "Explicit coverage QA opt-in required; not a product mode.")
endif()
# Refuse explicitly supplied project/toolchain injections even when disabled.
# The separate physical launcher must also prove a fresh external cache.
if(NOT "${CMAKE_TOOLCHAIN_FILE}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_INCLUDE}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_INCLUDE_BEFORE}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_TOP_LEVEL_INCLUDES}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_FlitzRamGroupedExactRankFullCoverageR0_INCLUDE}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_FlitzRamGroupedExactRankFullCoverageR0_INCLUDE_BEFORE}" STREQUAL ""
   OR NOT "${CMAKE_USER_MAKE_RULES_OVERRIDE}" STREQUAL ""
   OR NOT "${CMAKE_USER_MAKE_RULES_OVERRIDE_CXX}" STREQUAL ""
   OR NOT "${CMAKE_MODULE_PATH}" STREQUAL ""
   OR NOT "${CMAKE_CXX_COMPILER_LAUNCHER}" STREQUAL ""
   OR NOT "${CMAKE_CXX_LINKER_LAUNCHER}" STREQUAL "")
  message(FATAL_ERROR "No supplied project or toolchain injection is admitted.")
endif()

project(FlitzRamGroupedExactRankFullCoverageR0 LANGUAGES C CXX)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux"
   OR CMAKE_CROSSCOMPILING
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$"
   OR CMAKE_CONFIGURATION_TYPES
   OR NOT CMAKE_BUILD_TYPE STREQUAL "Release"
   OR NOT CMAKE_C_COMPILER_ID STREQUAL "Clang"
   OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang"
   OR NOT CMAKE_C_COMPILER_VERSION VERSION_EQUAL "22.1.2"
   OR NOT CMAKE_CXX_COMPILER_VERSION VERSION_EQUAL "22.1.2"
   OR NOT CMAKE_C_FLAGS STREQUAL "-fprofile-instr-generate -fcoverage-mapping"
   OR NOT CMAKE_CXX_FLAGS STREQUAL "-fprofile-instr-generate -fcoverage-mapping"
   OR NOT CMAKE_C_FLAGS_RELEASE STREQUAL "-O1"
   OR NOT CMAKE_CXX_FLAGS_RELEASE STREQUAL "-O1"
   OR NOT CMAKE_EXE_LINKER_FLAGS STREQUAL "-fprofile-instr-generate -Wl,--build-id=sha1"
   OR NOT CMAKE_SHARED_LINKER_FLAGS STREQUAL "-fprofile-instr-generate -Wl,--build-id=sha1"
   OR CMAKE_INTERPROCEDURAL_OPTIMIZATION)
  message(FATAL_ERROR "Exact x64 paired LLVM binary-ID group geometry required.")
endif()

# The current ordinary committed bodies are joined before and after the
# build by the common coverage producer. Validate the literal role geometry
# here without adding a stale historical source-content gate to daily CI.
function(require_ordinary_role relative)
  set(path "${repo_root}/${relative}")
  file(REAL_PATH "${path}" canonical)
  if(NOT canonical STREQUAL path OR IS_SYMLINK "${path}"
     OR NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
    message(FATAL_ERROR "Current ordinary source role required.")
  endif()
endfunction()

require_ordinary_role("research/common_cpu_block/block_codec_v1.cpp")
require_ordinary_role("research/common_cpu_block/block_codec_v1.hpp")
require_ordinary_role("research/common_cpu_block/block_codec_v1_exact_rank_candidate.cpp")
require_ordinary_role("research/common_cpu_block/block_codec_v1_exact_rank_candidate.hpp")
require_ordinary_role("research/common_cpu_block/block_codec_v1_exact_rank_candidate_tests.cpp")
require_ordinary_role("research/common_cpu_block/block_codec_v1_fast_nomatch.hpp")
require_ordinary_role("research/common_cpu_block/block_codec_v1_test_fixtures.hpp")
require_ordinary_role("research/common_cpu_block/block_codec_v1_wire.hpp")
require_ordinary_role("research/decimal_lane/adaptive_context/adaptive_context_frame.hpp")
require_ordinary_role("research/decimal_lane/adaptive_context/adaptive_context_oracle.hpp")
require_ordinary_role("research/decimal_lane/adaptive_context/adaptive_context_reference.hpp")
require_ordinary_role("research/decimal_lane/adaptive_context/phrase_dependency_profile.hpp")
require_ordinary_role("research/decimal_lane/context_rank/context_rank_frame.hpp")
require_ordinary_role("research/decimal_lane/context_rank/context_rank_frame_oracle.hpp")
require_ordinary_role("research/decimal_lane/context_rank/context_rank_oracle.hpp")
require_ordinary_role("research/decimal_lane/context_rank/context_rank_reference.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_jl_oracle.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_jl_reference.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_jl_types.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_literal_frame.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_literal_frame_oracle.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_residual_frame.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_residual_frame_oracle.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_residual_oracle.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_residual_reference.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_schedule_frame.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_schedule_frame_oracle.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_schedule_oracle.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_schedule_reference.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_tail_frame.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_tail_frame_oracle.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_jt_oracle.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_jt_reference.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_jt_types.hpp")
require_ordinary_role("research/private_app_cpu/owned_clean_phrase/owned_exact_rank_ladder.hpp")
require_ordinary_role("research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp")
require_ordinary_role("research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp")
require_ordinary_role("research/private_app_cpu/owned_clean_phrase/owned_wire_primitives.hpp")

# Separate exact original non-SAN test target, preserving all KAT/CASE rows.
set(RANK_REPO "${repo_root}")
set(RANK_COMMON "${RANK_REPO}/research/common_cpu_block")
set(RANK_CLEAN "${RANK_REPO}/research/private_app_cpu/owned_clean_phrase")
set(RANK_CONTEXT "${RANK_REPO}/research/decimal_lane/context_rank")
set(RANK_ADAPTIVE "${RANK_REPO}/research/decimal_lane/adaptive_context")

# Never link the maintained V1 library here. The private research TU alone
# includes the original implementation once, then its private alternative.
add_executable(
  flitz_exact_rank_full_v1_tests
  "${RANK_COMMON}/block_codec_v1_exact_rank_candidate.cpp"
  "${RANK_COMMON}/block_codec_v1_exact_rank_candidate_tests.cpp"
)
target_compile_definitions(
  flitz_exact_rank_full_v1_tests PRIVATE FLITZ_RAM_CLEAN_PHRASE_PROFILE=1
)
target_include_directories(
  flitz_exact_rank_full_v1_tests PRIVATE
  "${RANK_COMMON}" "${RANK_CLEAN}" "${RANK_CONTEXT}" "${RANK_ADAPTIVE}"
)

target_compile_features(flitz_exact_rank_full_v1_tests PRIVATE cxx_std_20)
set_target_properties(flitz_exact_rank_full_v1_tests PROPERTIES CXX_EXTENSIONS OFF)
target_compile_options(flitz_exact_rank_full_v1_tests PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
    -Werror -fno-lto -pthread -O2)
target_link_options(flitz_exact_rank_full_v1_tests PRIVATE -fno-lto -pthread)

enable_testing()
add_test(NAME exact_rank_full_v1_kat COMMAND flitz_exact_rank_full_v1_tests KAT)
set(RANK_TESTS exact_rank_full_v1_kat)
foreach(RANK_CASE RANGE 0 14)
  add_test(NAME "exact_rank_full_v1_case_${RANK_CASE}"
           COMMAND flitz_exact_rank_full_v1_tests CASE "${RANK_CASE}")
  list(APPEND RANK_TESTS "exact_rank_full_v1_case_${RANK_CASE}")
endforeach()
set_tests_properties(${RANK_TESTS} PROPERTIES TIMEOUT 900)
