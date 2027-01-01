cmake_minimum_required(VERSION 3.25)
# Independent complete v3-owner source-coverage QA only. The original standalone correctness
# project's GNU/MSVC/SAN gates and all product/default routes are unchanged.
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
option(FLITZ_RAM_ENABLE_GROUPED_V3_OWNER_COVERAGE_R0
  "Admit separate complete v3-owner coverage QA only" OFF)
if(NOT FLITZ_RAM_ENABLE_GROUPED_V3_OWNER_COVERAGE_R0)
  message(FATAL_ERROR "Explicit coverage QA opt-in required; not a product mode.")
endif()
project(FlitzRamGroupedV3OwnerCoverageR0 LANGUAGES C CXX)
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

require_ordinary_role("research/adaptive_page/adaptive_page.hpp")
require_ordinary_role("research/adaptive_page/owned_adaptive_arena.hpp")
require_ordinary_role("research/adaptive_page/owned_adaptive_buffer.hpp")
require_ordinary_role("research/adaptive_page/owned_adaptive_page.hpp")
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
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_literal_frame_tests.cpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_schedule_frame.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_schedule_frame_oracle.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_schedule_frame_tests.cpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_schedule_oracle.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_schedule_reference.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_tail_frame.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_tail_frame_oracle.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_joint_tail_frame_tests.cpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_jt_oracle.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_jt_reference.hpp")
require_ordinary_role("research/decimal_lane/context_rank/cr_jt_types.hpp")
require_ordinary_role("research/decimal_lane/tagged_context/tagged_context_oracle.hpp")
require_ordinary_role("research/decimal_lane/tagged_context/tagged_context_reference.hpp")
require_ordinary_role("research/decimal_lane/tagged_context/tagged_direct_frame.hpp")
require_ordinary_role("research/decimal_lane/tagged_context/tagged_direct_frame_oracle.hpp")
require_ordinary_role("research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp")
require_ordinary_role("research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp")
require_ordinary_role("research/private_app_cpu/owned_clean_phrase/owned_wire_primitives.hpp")
require_ordinary_role("research/private_app_cpu/owned_hybrid_block.hpp")
require_ordinary_role("research/private_app_cpu/owned_hybrid_facade/owned_hybrid_facade_gate.hpp")
require_ordinary_role("research/private_app_cpu/owned_v2_geometry/owned_v2_record.hpp")
require_ordinary_role("research/private_app_cpu/owned_v3/owned_v3_api.cpp")
require_ordinary_role("research/private_app_cpu/owned_v3/owned_v3_api.hpp")
require_ordinary_role("research/private_app_cpu/owned_v3/owned_v3_codec.hpp")
require_ordinary_role("research/private_app_cpu/owned_v3/owned_v3_owner_tests.cpp")
require_ordinary_role("research/private_app_cpu/owned_v3/owned_v3_record.hpp")
require_ordinary_role("research/private_app_cpu/owned_v3/owned_v3_record_tests.cpp")

# Original standalone source directory is retained for every donor target.
# This distinct instrumented QA root selects the original non-SAN branch only.
# The original GNU and separately admitted SAN routes remain unchanged.
set(source_dir "${repo_root}/research/private_app_cpu/owned_v3")
set(FLITZ_RAM_CLEAN_OWNER_V3_SANITIZERS OFF)

# One implementation TU and opaque API. Tests
# never combine old/clean profile objects.
add_library(flitz_ram_owned_v3_dev STATIC "${source_dir}/owned_v3_api.cpp")
target_compile_definitions(flitz_ram_owned_v3_dev PRIVATE
  FLITZ_RAM_CLEAN_PHRASE_PROFILE=1)
target_include_directories(flitz_ram_owned_v3_dev PUBLIC "${source_dir}")
target_compile_features(flitz_ram_owned_v3_dev PUBLIC cxx_std_20)
add_executable(flitz_ram_owned_v3_controls
  "${source_dir}/owned_v3_owner_tests.cpp")
target_link_libraries(flitz_ram_owned_v3_controls PRIVATE flitz_ram_owned_v3_dev
)
add_executable(flitz_ram_owned_v3_geometry
  "${source_dir}/owned_v3_record_tests.cpp")
target_include_directories(flitz_ram_owned_v3_geometry PRIVATE
    "${repo_root}/research/private_app_cpu/owned_v2_geometry")

set(RANK_DIR "${repo_root}/research/decimal_lane/context_rank")
add_executable(flitz_ram_owned_v3_js
  "${RANK_DIR}/cr_joint_schedule_frame_tests.cpp")
add_executable(flitz_ram_owned_v3_jl
  "${RANK_DIR}/cr_joint_literal_frame_tests.cpp")
add_executable(flitz_ram_owned_v3_jt "${RANK_DIR}/cr_joint_tail_frame_tests.cpp"
)
foreach(target IN ITEMS flitz_ram_owned_v3_js flitz_ram_owned_v3_jl
  flitz_ram_owned_v3_jt)
  target_compile_definitions("${target}" PRIVATE
    FLITZ_RAM_CLEAN_PHRASE_PROFILE=1)
endforeach()

set(TEST_TARGETS flitz_ram_owned_v3_controls flitz_ram_owned_v3_geometry
    flitz_ram_owned_v3_js flitz_ram_owned_v3_jl flitz_ram_owned_v3_jt)
foreach(target IN ITEMS flitz_ram_owned_v3_dev ${TEST_TARGETS})
  target_compile_features("${target}" PRIVATE cxx_std_20)
  target_include_directories("${target}" PRIVATE
        "${repo_root}" "${RANK_DIR}"
        "${repo_root}/research/decimal_lane/adaptive_context"
        "${repo_root}/research/adaptive_page"
        "${repo_root}/research/decimal_lane/tagged_context"
        "${repo_root}/research/private_app_cpu/owned_clean_phrase")
  set_target_properties("${target}" PROPERTIES
        CXX_EXTENSIONS OFF
        INTERPROCEDURAL_OPTIMIZATION FALSE
        RUNTIME_OUTPUT_DIRECTORY "${binary_dir}"
        ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")
  target_compile_options("${target}" PRIVATE
        -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror
    -fno-lto)
  if(NOT target STREQUAL "flitz_ram_owned_v3_dev")
    target_link_options("${target}" PRIVATE -fno-lto)
  endif()
  if(FLITZ_RAM_CLEAN_OWNER_V3_SANITIZERS)
    target_compile_options("${target}" PRIVATE
            -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
      -fno-sanitize-recover=all)
    if(NOT target STREQUAL "flitz_ram_owned_v3_dev")
      target_link_options("${target}" PRIVATE -fsanitize=address,undefined
        -fno-sanitize-recover=all)
    endif()
  else()
    target_compile_options("${target}" PRIVATE -O2)
  endif()
endforeach()

# These five standalone correctness tests are not automatic product builds.
# Actual CMake invocation and other platforms require separate qualification.
enable_testing()
foreach(target IN LISTS TEST_TARGETS)
  add_test(NAME "${target}" COMMAND "$<TARGET_FILE:${target}>")
  set_tests_properties("${target}" PROPERTIES
        WORKING_DIRECTORY "${binary_dir}" TIMEOUT 120 LABELS correctness)
endforeach()
