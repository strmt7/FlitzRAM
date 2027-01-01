cmake_minimum_required(VERSION 3.25)
# Independent source-coverage QA only. The original standalone correctness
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
option(FLITZ_RAM_ENABLE_GROUPED_BLOCK_STORE_COVERAGE_R0
  "Admit separate complete block-store/snapshot coverage QA only" OFF)
if(NOT FLITZ_RAM_ENABLE_GROUPED_BLOCK_STORE_COVERAGE_R0)
  message(FATAL_ERROR "Explicit coverage QA opt-in required; not a product mode.")
endif()
project(FlitzRamGroupedBlockStoreCoverageR0 LANGUAGES C CXX)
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

# Preserve the original non-SAN GNU correctness target's C++20 and strict
# options, including -O2 at target scope. The global Clang instrumentation
# above is separate; no GNU/MSVC compatibility or product promotion is implied.
function(block_coverage_profile target)
  target_compile_features(${target} PRIVATE cxx_std_20)
  set_target_properties(${target} PROPERTIES
    CXX_EXTENSIONS OFF INTERPROCEDURAL_OPTIMIZATION FALSE)
  target_compile_options(${target} PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
    -Werror -fno-lto -O2)
endfunction()

enable_testing()
require_ordinary_role("research/common_cpu_block/block_codec_v1.cpp")
require_ordinary_role("research/common_cpu_block/owned_stable_radix_graph_tests.cpp")
require_ordinary_role("research/common_cpu_block/owned_stable_radix_predecessor_tests.cpp")
require_ordinary_role("research/private_app_cpu/common_block_store/batch_read_v1_tests.cpp")
require_ordinary_role("research/private_app_cpu/common_block_store/block_store_v1.cpp")
require_ordinary_role("research/private_app_cpu/common_block_store/block_store_v1_tests.cpp")
require_ordinary_role(
"research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.cpp"
)
require_ordinary_role(
"research/private_app_cpu/common_block_store/pressure_snapshot_access_v1_tests.cpp"
)
require_ordinary_role("research/private_app_cpu/common_block_store/pressure_store_v1.cpp")
require_ordinary_role(
"research/private_app_cpu/common_block_store/pressure_store_v1_tests.cpp"
)
require_ordinary_role("research/private_app_cpu/common_block_store/snapshot_delta_v1.cpp")
require_ordinary_role(
"research/private_app_cpu/common_block_store/snapshot_delta_v1_tests.cpp"
)
require_ordinary_role("research/private_app_cpu/common_block_store/snapshot_manifest_v1.cpp")
require_ordinary_role(
"research/private_app_cpu/common_block_store/snapshot_manifest_v1_tests.cpp"
)
require_ordinary_role(
"research/private_app_cpu/common_block_store/win32_pressure_sample_model_tests.cpp"
)

# Original donor target flitz_ram_common_cpu_block_v1.
add_library(flitz_ram_common_cpu_block_v1 STATIC
  "${repo_root}/research/common_cpu_block/block_codec_v1.cpp")
block_coverage_profile(flitz_ram_common_cpu_block_v1)
target_compile_definitions(flitz_ram_common_cpu_block_v1 PRIVATE
  FLITZ_RAM_CLEAN_PHRASE_PROFILE=1)
target_include_directories(flitz_ram_common_cpu_block_v1 PRIVATE
  "${repo_root}"
  "${repo_root}/research/decimal_lane/context_rank"
  "${repo_root}/research/decimal_lane/adaptive_context"
  "${repo_root}/research/decimal_lane/distance_class"
  "${repo_root}/research/private_app_cpu/owned_clean_phrase")
target_include_directories(flitz_ram_common_cpu_block_v1 PUBLIC
  "${repo_root}/research/common_cpu_block")
set_target_properties(flitz_ram_common_cpu_block_v1 PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_store_normal.
add_library(flitz_ram_private_v1_store_normal STATIC
  "${repo_root}/research/private_app_cpu/common_block_store/block_store_v1.cpp")
block_coverage_profile(flitz_ram_private_v1_store_normal)
target_link_libraries(flitz_ram_private_v1_store_normal PRIVATE
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_store_normal PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_store_normal_controls.
add_executable(flitz_ram_private_v1_store_normal_controls
  "${repo_root}/research/private_app_cpu/common_block_store/block_store_v1_tests.cpp")
block_coverage_profile(flitz_ram_private_v1_store_normal_controls)
target_link_libraries(flitz_ram_private_v1_store_normal_controls PRIVATE
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_store_normal_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_store_normal_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_store_normal_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_store_normal_controls>")
set_tests_properties(flitz_ram_private_v1_store_normal_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_store_probe.
add_library(flitz_ram_private_v1_store_probe STATIC
  "${repo_root}/research/private_app_cpu/common_block_store/block_store_v1.cpp")
block_coverage_profile(flitz_ram_private_v1_store_probe)
target_compile_definitions(flitz_ram_private_v1_store_probe PRIVATE
  FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1)
target_link_libraries(flitz_ram_private_v1_store_probe PRIVATE
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_store_probe PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_store_probe_controls.
add_executable(flitz_ram_private_v1_store_probe_controls
  "${repo_root}/research/private_app_cpu/common_block_store/block_store_v1_tests.cpp")
block_coverage_profile(flitz_ram_private_v1_store_probe_controls)
target_compile_definitions(flitz_ram_private_v1_store_probe_controls PRIVATE
  FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1)
target_link_libraries(flitz_ram_private_v1_store_probe_controls PRIVATE
  flitz_ram_private_v1_store_probe
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_store_probe_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_store_probe_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_store_probe_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_store_probe_controls>")
set_tests_properties(flitz_ram_private_v1_store_probe_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_stable_radix_predecessor_controls.
add_executable(flitz_ram_stable_radix_predecessor_controls
  "${repo_root}/research/common_cpu_block/owned_stable_radix_predecessor_tests.cpp")
block_coverage_profile(flitz_ram_stable_radix_predecessor_controls)
target_include_directories(flitz_ram_stable_radix_predecessor_controls PRIVATE
  "${repo_root}/research/common_cpu_block"
  "${repo_root}/research/private_app_cpu/owned_clean_phrase")
set_target_properties(flitz_ram_stable_radix_predecessor_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_stable_radix_predecessor_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_stable_radix_predecessor_controls COMMAND
  "$<TARGET_FILE:flitz_ram_stable_radix_predecessor_controls>")
set_tests_properties(flitz_ram_stable_radix_predecessor_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_stable_radix_graph_controls.
add_executable(flitz_ram_stable_radix_graph_controls
  "${repo_root}/research/common_cpu_block/owned_stable_radix_graph_tests.cpp")
block_coverage_profile(flitz_ram_stable_radix_graph_controls)
target_include_directories(flitz_ram_stable_radix_graph_controls PRIVATE
  "${repo_root}/research/common_cpu_block"
  "${repo_root}/research/private_app_cpu/owned_clean_phrase")
set_target_properties(flitz_ram_stable_radix_graph_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_stable_radix_graph_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_stable_radix_graph_controls COMMAND
  "$<TARGET_FILE:flitz_ram_stable_radix_graph_controls>")
set_tests_properties(flitz_ram_stable_radix_graph_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_snapshot_normal.
add_library(flitz_ram_private_v1_snapshot_normal STATIC
  "${repo_root}/research/private_app_cpu/common_block_store/snapshot_manifest_v1.cpp")
block_coverage_profile(flitz_ram_private_v1_snapshot_normal)
target_link_libraries(flitz_ram_private_v1_snapshot_normal PRIVATE
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_snapshot_normal PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_snapshot_normal_controls.
add_executable(flitz_ram_private_v1_snapshot_normal_controls
  "${repo_root}/research/private_app_cpu/common_block_store/snapshot_manifest_v1_tests.cpp")
block_coverage_profile(flitz_ram_private_v1_snapshot_normal_controls)
target_link_libraries(flitz_ram_private_v1_snapshot_normal_controls PRIVATE
  flitz_ram_private_v1_snapshot_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_snapshot_normal_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_snapshot_normal_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_snapshot_normal_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_snapshot_normal_controls>")
set_tests_properties(flitz_ram_private_v1_snapshot_normal_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_snapshot_probe.
add_library(flitz_ram_private_v1_snapshot_probe STATIC
  "${repo_root}/research/private_app_cpu/common_block_store/snapshot_manifest_v1.cpp")
block_coverage_profile(flitz_ram_private_v1_snapshot_probe)
target_compile_definitions(flitz_ram_private_v1_snapshot_probe PRIVATE
  FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE=1)
target_link_libraries(flitz_ram_private_v1_snapshot_probe PRIVATE
  flitz_ram_private_v1_store_probe
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_snapshot_probe PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_snapshot_probe_controls.
add_executable(flitz_ram_private_v1_snapshot_probe_controls
  "${repo_root}/research/private_app_cpu/common_block_store/snapshot_manifest_v1_tests.cpp")
block_coverage_profile(flitz_ram_private_v1_snapshot_probe_controls)
target_compile_definitions(flitz_ram_private_v1_snapshot_probe_controls PRIVATE
  FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE=1
  FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1)
target_link_libraries(flitz_ram_private_v1_snapshot_probe_controls PRIVATE
  flitz_ram_private_v1_snapshot_probe
  flitz_ram_private_v1_store_probe
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_snapshot_probe_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_snapshot_probe_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_snapshot_probe_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_snapshot_probe_controls>")
set_tests_properties(flitz_ram_private_v1_snapshot_probe_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_delta_normal.
add_library(flitz_ram_private_v1_delta_normal STATIC
  "${repo_root}/research/private_app_cpu/common_block_store/snapshot_delta_v1.cpp")
block_coverage_profile(flitz_ram_private_v1_delta_normal)
target_link_libraries(flitz_ram_private_v1_delta_normal PRIVATE
  flitz_ram_private_v1_snapshot_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_delta_normal PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_delta_normal_controls.
add_executable(flitz_ram_private_v1_delta_normal_controls
  "${repo_root}/research/private_app_cpu/common_block_store/snapshot_delta_v1_tests.cpp")
block_coverage_profile(flitz_ram_private_v1_delta_normal_controls)
target_link_libraries(flitz_ram_private_v1_delta_normal_controls PRIVATE
  flitz_ram_private_v1_delta_normal
  flitz_ram_private_v1_snapshot_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_delta_normal_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_delta_normal_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_delta_normal_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_delta_normal_controls>")
set_tests_properties(flitz_ram_private_v1_delta_normal_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_delta_probe.
add_library(flitz_ram_private_v1_delta_probe STATIC
  "${repo_root}/research/private_app_cpu/common_block_store/snapshot_delta_v1.cpp")
block_coverage_profile(flitz_ram_private_v1_delta_probe)
target_compile_definitions(flitz_ram_private_v1_delta_probe PRIVATE
  FLITZ_PRIVATE_V1_DELTA_TEST_PROBE=1)
target_link_libraries(flitz_ram_private_v1_delta_probe PRIVATE
  flitz_ram_private_v1_snapshot_probe
  flitz_ram_private_v1_store_probe
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_delta_probe PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_delta_probe_controls.
add_executable(flitz_ram_private_v1_delta_probe_controls
  "${repo_root}/research/private_app_cpu/common_block_store/snapshot_delta_v1_tests.cpp")
block_coverage_profile(flitz_ram_private_v1_delta_probe_controls)
target_compile_definitions(flitz_ram_private_v1_delta_probe_controls PRIVATE
  FLITZ_PRIVATE_V1_DELTA_TEST_PROBE=1
  FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE=1)
target_link_libraries(flitz_ram_private_v1_delta_probe_controls PRIVATE
  flitz_ram_private_v1_delta_probe
  flitz_ram_private_v1_snapshot_probe
  flitz_ram_private_v1_store_probe
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_delta_probe_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_delta_probe_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_delta_probe_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_delta_probe_controls>")
set_tests_properties(flitz_ram_private_v1_delta_probe_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_pressure_normal.
add_library(flitz_ram_private_v1_pressure_normal STATIC
  "${repo_root}/research/private_app_cpu/common_block_store/pressure_store_v1.cpp")
block_coverage_profile(flitz_ram_private_v1_pressure_normal)
target_link_libraries(flitz_ram_private_v1_pressure_normal PRIVATE
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_pressure_normal PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_pressure_normal_controls.
add_executable(flitz_ram_private_v1_pressure_normal_controls
  "${repo_root}/research/private_app_cpu/common_block_store/pressure_store_v1_tests.cpp")
block_coverage_profile(flitz_ram_private_v1_pressure_normal_controls)
target_link_libraries(flitz_ram_private_v1_pressure_normal_controls PRIVATE
  flitz_ram_private_v1_pressure_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_pressure_normal_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_pressure_normal_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_pressure_normal_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_pressure_normal_controls>")
set_tests_properties(flitz_ram_private_v1_pressure_normal_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_pressure_probe.
add_library(flitz_ram_private_v1_pressure_probe STATIC
  "${repo_root}/research/private_app_cpu/common_block_store/pressure_store_v1.cpp")
block_coverage_profile(flitz_ram_private_v1_pressure_probe)
target_link_libraries(flitz_ram_private_v1_pressure_probe PRIVATE
  flitz_ram_private_v1_store_probe
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_pressure_probe PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_pressure_probe_controls.
add_executable(flitz_ram_private_v1_pressure_probe_controls
  "${repo_root}/research/private_app_cpu/common_block_store/pressure_store_v1_tests.cpp")
block_coverage_profile(flitz_ram_private_v1_pressure_probe_controls)
target_compile_definitions(flitz_ram_private_v1_pressure_probe_controls PRIVATE
  FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1)
target_link_libraries(flitz_ram_private_v1_pressure_probe_controls PRIVATE
  flitz_ram_private_v1_pressure_probe
  flitz_ram_private_v1_store_probe
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_pressure_probe_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_pressure_probe_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_pressure_probe_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_pressure_probe_controls>")
set_tests_properties(flitz_ram_private_v1_pressure_probe_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_pressure_snapshot_normal.
add_library(flitz_ram_private_v1_pressure_snapshot_normal STATIC
  "${repo_root}/research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.cpp")
block_coverage_profile(flitz_ram_private_v1_pressure_snapshot_normal)
target_link_libraries(flitz_ram_private_v1_pressure_snapshot_normal PRIVATE
  flitz_ram_private_v1_pressure_normal
  flitz_ram_private_v1_snapshot_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_pressure_snapshot_normal PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_pressure_snapshot_normal_controls.
add_executable(flitz_ram_private_v1_pressure_snapshot_normal_controls
  "${repo_root}/research/private_app_cpu/common_block_store/pressure_snapshot_access_v1_tests.cpp")
block_coverage_profile(flitz_ram_private_v1_pressure_snapshot_normal_controls)
target_link_libraries(flitz_ram_private_v1_pressure_snapshot_normal_controls PRIVATE
  flitz_ram_private_v1_pressure_snapshot_normal
  flitz_ram_private_v1_pressure_normal
  flitz_ram_private_v1_snapshot_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_pressure_snapshot_normal_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_pressure_snapshot_normal_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_pressure_snapshot_normal_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_pressure_snapshot_normal_controls>")
set_tests_properties(flitz_ram_private_v1_pressure_snapshot_normal_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_pressure_snapshot_probe.
add_library(flitz_ram_private_v1_pressure_snapshot_probe STATIC
  "${repo_root}/research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.cpp")
block_coverage_profile(flitz_ram_private_v1_pressure_snapshot_probe)
target_compile_definitions(flitz_ram_private_v1_pressure_snapshot_probe PRIVATE
  FLITZ_PRIVATE_V1_PRESSURE_SNAPSHOT_TEST_PROBE=1)
target_link_libraries(flitz_ram_private_v1_pressure_snapshot_probe PRIVATE
  flitz_ram_private_v1_pressure_probe
  flitz_ram_private_v1_snapshot_probe
  flitz_ram_private_v1_store_probe
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_pressure_snapshot_probe PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_pressure_snapshot_probe_controls.
add_executable(flitz_ram_private_v1_pressure_snapshot_probe_controls
  "${repo_root}/research/private_app_cpu/common_block_store/pressure_snapshot_access_v1_tests.cpp")
block_coverage_profile(flitz_ram_private_v1_pressure_snapshot_probe_controls)
target_compile_definitions(flitz_ram_private_v1_pressure_snapshot_probe_controls PRIVATE
  FLITZ_PRIVATE_V1_PRESSURE_SNAPSHOT_TEST_PROBE=1
  FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE=1
  FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1)
target_link_libraries(flitz_ram_private_v1_pressure_snapshot_probe_controls PRIVATE
  flitz_ram_private_v1_pressure_snapshot_probe
  flitz_ram_private_v1_pressure_probe
  flitz_ram_private_v1_snapshot_probe
  flitz_ram_private_v1_store_probe
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_pressure_snapshot_probe_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_pressure_snapshot_probe_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_pressure_snapshot_probe_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_pressure_snapshot_probe_controls>")
set_tests_properties(flitz_ram_private_v1_pressure_snapshot_probe_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_batch_store_probe.
add_library(flitz_ram_private_v1_batch_store_probe STATIC
  "${repo_root}/research/private_app_cpu/common_block_store/block_store_v1.cpp")
block_coverage_profile(flitz_ram_private_v1_batch_store_probe)
target_compile_definitions(flitz_ram_private_v1_batch_store_probe PRIVATE
  FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1
  FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE=1)
target_link_libraries(flitz_ram_private_v1_batch_store_probe PRIVATE
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_batch_store_probe PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_batch_pressure_probe.
add_library(flitz_ram_private_v1_batch_pressure_probe STATIC
  "${repo_root}/research/private_app_cpu/common_block_store/pressure_store_v1.cpp")
block_coverage_profile(flitz_ram_private_v1_batch_pressure_probe)
target_compile_definitions(flitz_ram_private_v1_batch_pressure_probe PRIVATE
  FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1
  FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE=1)
target_link_libraries(flitz_ram_private_v1_batch_pressure_probe PRIVATE
  flitz_ram_private_v1_batch_store_probe
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_batch_pressure_probe PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_batch_read_normal_controls.
add_executable(flitz_ram_private_v1_batch_read_normal_controls
  "${repo_root}/research/private_app_cpu/common_block_store/batch_read_v1_tests.cpp")
block_coverage_profile(flitz_ram_private_v1_batch_read_normal_controls)
target_link_libraries(flitz_ram_private_v1_batch_read_normal_controls PRIVATE
  flitz_ram_private_v1_pressure_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_batch_read_normal_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_batch_read_normal_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_batch_read_normal_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_batch_read_normal_controls>")
set_tests_properties(flitz_ram_private_v1_batch_read_normal_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_batch_read_probe_controls.
add_executable(flitz_ram_private_v1_batch_read_probe_controls
  "${repo_root}/research/private_app_cpu/common_block_store/batch_read_v1_tests.cpp")
block_coverage_profile(flitz_ram_private_v1_batch_read_probe_controls)
target_compile_definitions(flitz_ram_private_v1_batch_read_probe_controls PRIVATE
  FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1
  FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE=1)
target_link_libraries(flitz_ram_private_v1_batch_read_probe_controls PRIVATE
  flitz_ram_private_v1_batch_pressure_probe
  flitz_ram_private_v1_batch_store_probe
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_batch_read_probe_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_batch_read_probe_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_batch_read_probe_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_batch_read_probe_controls>")
set_tests_properties(flitz_ram_private_v1_batch_read_probe_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_win32_pressure_sample_model_controls.
add_executable(flitz_ram_win32_pressure_sample_model_controls
  "${repo_root}/research/private_app_cpu/common_block_store/win32_pressure_sample_model_tests.cpp")
block_coverage_profile(flitz_ram_win32_pressure_sample_model_controls)
set_target_properties(flitz_ram_win32_pressure_sample_model_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_win32_pressure_sample_model_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_win32_pressure_sample_model_controls COMMAND
  "$<TARGET_FILE:flitz_ram_win32_pressure_sample_model_controls>")
set_tests_properties(flitz_ram_win32_pressure_sample_model_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

