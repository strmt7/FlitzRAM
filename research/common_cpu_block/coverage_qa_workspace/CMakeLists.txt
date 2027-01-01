cmake_minimum_required(VERSION 3.25)
# Independent workspace/GUI-model/paid-record source-coverage QA only. The original standalone correctness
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
option(FLITZ_RAM_ENABLE_GROUPED_WORKSPACE_COVERAGE_R0
  "Admit separate complete workspace/GUI-model/paid-record coverage QA only" OFF)
if(NOT FLITZ_RAM_ENABLE_GROUPED_WORKSPACE_COVERAGE_R0)
  message(FATAL_ERROR "Explicit coverage QA opt-in required; not a product mode.")
endif()
project(FlitzRamGroupedWorkspaceCoverageR0 LANGUAGES C CXX)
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
require_ordinary_role("research/adaptive_page/adaptive_page.hpp")
require_ordinary_role("research/adaptive_page/owned_adaptive_arena.hpp")
require_ordinary_role("research/adaptive_page/owned_adaptive_buffer.hpp")
require_ordinary_role("research/adaptive_page/owned_adaptive_page.hpp")
require_ordinary_role("research/common_cpu_block/block_codec_v1.cpp")
require_ordinary_role("research/common_cpu_block/block_codec_v1.hpp")
require_ordinary_role("research/common_cpu_block/block_codec_v1_fast_nomatch.hpp")
require_ordinary_role("research/common_cpu_block/block_codec_v1_wire.hpp")
require_ordinary_role("research/common_cpu_block/owned_paid_record_lane_v1.cpp")
require_ordinary_role("research/common_cpu_block/owned_paid_record_lane_v1.hpp")
require_ordinary_role("research/common_cpu_block/test_owned_paid_record_lane_v1.cpp")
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
require_ordinary_role("research/private_app_cpu/common_block_store/batch_read_v1_test_probe.hpp")
require_ordinary_role("research/private_app_cpu/common_block_store/block_store_v1.cpp")
require_ordinary_role("research/private_app_cpu/common_block_store/block_store_v1.hpp")
require_ordinary_role("research/private_app_cpu/common_block_store/block_store_v1_test_probe.hpp")
require_ordinary_role("research/private_app_cpu/common_block_store/pressure_store_v1.cpp")
require_ordinary_role("research/private_app_cpu/common_block_store/pressure_store_v1.hpp")
require_ordinary_role("research/private_app_cpu/common_block_store/win32_pressure_session_v1.hpp")
require_ordinary_role("research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp")
require_ordinary_role("research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp")
require_ordinary_role("research/private_app_cpu/owned_clean_phrase/owned_wire_primitives.hpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_gui_fake_transport_v1.hpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_gui_fake_transport_v1_tests.cpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_gui_mailbox_v1.hpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_gui_mailbox_v1_tests.cpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_gui_model_v1.hpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_gui_model_v1_tests.cpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_gui_native_shaped_ops_v1.hpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_gui_native_shaped_ops_v1_tests.cpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_gui_native_transport_policy_v1.hpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_gui_native_transport_policy_v1_tests.cpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_v1.cpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_v1.hpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_v1_tests.cpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_worker_v1_detail.hpp")
require_ordinary_role("research/private_app_cpu/pressure_workspace_worker_v1_tests.cpp")
require_ordinary_role("research/private_app_cpu/private_workspace_command_v1.cpp")
require_ordinary_role("research/private_app_cpu/private_workspace_command_v1.hpp")
require_ordinary_role("research/private_app_cpu/private_workspace_v1.cpp")
require_ordinary_role("research/private_app_cpu/private_workspace_v1.hpp")
require_ordinary_role("research/private_app_cpu/private_workspace_v1_cli.cpp")
require_ordinary_role("research/private_app_cpu/private_workspace_v1_tests.cpp")
require_ordinary_role("research/private_app_cpu/ram_private_cpu_harness.hpp")
require_ordinary_role("research/private_app_cpu/ram_private_cpu_main.cpp")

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

# Original donor target flitz_ram_private_v1_pressure_normal.
add_library(flitz_ram_private_v1_pressure_normal STATIC
  "${repo_root}/research/private_app_cpu/common_block_store/pressure_store_v1.cpp")
block_coverage_profile(flitz_ram_private_v1_pressure_normal)
target_link_libraries(flitz_ram_private_v1_pressure_normal PRIVATE
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_pressure_normal PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_pressure_probe.
add_library(flitz_ram_private_v1_pressure_probe STATIC
  "${repo_root}/research/private_app_cpu/common_block_store/pressure_store_v1.cpp")
block_coverage_profile(flitz_ram_private_v1_pressure_probe)
target_link_libraries(flitz_ram_private_v1_pressure_probe PRIVATE
  flitz_ram_private_v1_store_probe
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_pressure_probe PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_private_v1_workspace_command.
add_library(flitz_ram_private_v1_workspace_command OBJECT
  "${repo_root}/research/private_app_cpu/private_workspace_command_v1.cpp"
)
block_coverage_profile(flitz_ram_private_v1_workspace_command)

# Original donor target flitz_ram_private_v1_workspace_core.
add_library(flitz_ram_private_v1_workspace_core OBJECT
  "${repo_root}/research/private_app_cpu/private_workspace_v1.cpp"
)
block_coverage_profile(flitz_ram_private_v1_workspace_core)

# Original donor target flitz_ram_private_v1_workspace_main.
add_library(flitz_ram_private_v1_workspace_main OBJECT
  "${repo_root}/research/private_app_cpu/ram_private_cpu_main.cpp"
)
block_coverage_profile(flitz_ram_private_v1_workspace_main)
target_compile_definitions(flitz_ram_private_v1_workspace_main PRIVATE
  FLITZ_PRIVATE_V1_INTERNAL_WORKSPACE=1)

# Original donor target flitz_ram_private_v1_workspace_legacy_cli.
add_executable(flitz_ram_private_v1_workspace_legacy_cli
  "${repo_root}/research/private_app_cpu/ram_private_cpu_main.cpp"
)
block_coverage_profile(flitz_ram_private_v1_workspace_legacy_cli)
set_target_properties(flitz_ram_private_v1_workspace_legacy_cli PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_workspace_legacy_cli PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_workspace_legacy_self_test COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_workspace_legacy_cli>" "--self-test")
set_tests_properties(flitz_ram_private_v1_workspace_legacy_self_test PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_workspace_internal_cli.
add_executable(flitz_ram_private_v1_workspace_internal_cli
  "${repo_root}/research/private_app_cpu/private_workspace_v1_cli.cpp"
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_core>
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_main>
)
block_coverage_profile(flitz_ram_private_v1_workspace_internal_cli)
target_link_libraries(flitz_ram_private_v1_workspace_internal_cli PRIVATE
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_workspace_internal_cli PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_workspace_internal_cli PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_workspace_internal_self_test COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_workspace_internal_cli>" "--self-test")
set_tests_properties(flitz_ram_private_v1_workspace_internal_self_test PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_workspace_normal_controls.
add_executable(flitz_ram_private_v1_workspace_normal_controls
  "${repo_root}/research/private_app_cpu/private_workspace_v1_tests.cpp"
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_core>
)
block_coverage_profile(flitz_ram_private_v1_workspace_normal_controls)
target_link_libraries(flitz_ram_private_v1_workspace_normal_controls PRIVATE
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_workspace_normal_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_workspace_normal_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_workspace_normal_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_workspace_normal_controls>")
set_tests_properties(flitz_ram_private_v1_workspace_normal_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_workspace_probe_controls.
add_executable(flitz_ram_private_v1_workspace_probe_controls
  "${repo_root}/research/private_app_cpu/private_workspace_v1_tests.cpp"
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_core>
)
block_coverage_profile(flitz_ram_private_v1_workspace_probe_controls)
target_compile_definitions(flitz_ram_private_v1_workspace_probe_controls PRIVATE
  FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1)
target_link_libraries(flitz_ram_private_v1_workspace_probe_controls PRIVATE
  flitz_ram_private_v1_store_probe
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_workspace_probe_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_workspace_probe_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_workspace_probe_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_workspace_probe_controls>")
set_tests_properties(flitz_ram_private_v1_workspace_probe_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_pressure_workspace_normal.
add_library(flitz_ram_private_v1_pressure_workspace_normal OBJECT
  "${repo_root}/research/private_app_cpu/pressure_workspace_v1.cpp"
)
block_coverage_profile(flitz_ram_private_v1_pressure_workspace_normal)

# Original donor target flitz_ram_private_v1_pressure_workspace_probe.
add_library(flitz_ram_private_v1_pressure_workspace_probe OBJECT
  "${repo_root}/research/private_app_cpu/pressure_workspace_v1.cpp"
)
block_coverage_profile(flitz_ram_private_v1_pressure_workspace_probe)
target_compile_definitions(flitz_ram_private_v1_pressure_workspace_probe PRIVATE
  FLITZ_PRIVATE_V1_PRESSURE_WORKSPACE_TEST_PROBE=1)

# Original donor target flitz_ram_private_v1_pressure_workspace_normal_controls.
add_executable(flitz_ram_private_v1_pressure_workspace_normal_controls
  "${repo_root}/research/private_app_cpu/pressure_workspace_v1_tests.cpp"
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
  $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
)
block_coverage_profile(flitz_ram_private_v1_pressure_workspace_normal_controls)
target_link_libraries(flitz_ram_private_v1_pressure_workspace_normal_controls PRIVATE
  flitz_ram_private_v1_pressure_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_pressure_workspace_normal_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_pressure_workspace_normal_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_pressure_workspace_normal_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_pressure_workspace_normal_controls>")
set_tests_properties(flitz_ram_private_v1_pressure_workspace_normal_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_pressure_workspace_probe_controls.
add_executable(flitz_ram_private_v1_pressure_workspace_probe_controls
  "${repo_root}/research/private_app_cpu/pressure_workspace_v1_tests.cpp"
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
  $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_probe>
)
block_coverage_profile(flitz_ram_private_v1_pressure_workspace_probe_controls)
target_compile_definitions(flitz_ram_private_v1_pressure_workspace_probe_controls PRIVATE
  FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1 FLITZ_PRIVATE_V1_PRESSURE_WORKSPACE_TEST_PROBE=1)
target_link_libraries(flitz_ram_private_v1_pressure_workspace_probe_controls PRIVATE
  flitz_ram_private_v1_pressure_probe
  flitz_ram_private_v1_store_probe
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_pressure_workspace_probe_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_pressure_workspace_probe_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_pressure_workspace_probe_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_pressure_workspace_probe_controls>")
set_tests_properties(flitz_ram_private_v1_pressure_workspace_probe_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_pressure_worker_controls.
add_executable(flitz_ram_private_v1_pressure_worker_controls
  "${repo_root}/research/private_app_cpu/pressure_workspace_worker_v1_tests.cpp"
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
  $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
)
block_coverage_profile(flitz_ram_private_v1_pressure_worker_controls)
target_link_libraries(flitz_ram_private_v1_pressure_worker_controls PRIVATE
  flitz_ram_private_v1_pressure_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_pressure_worker_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_pressure_worker_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_pressure_worker_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_pressure_worker_controls>")
set_tests_properties(flitz_ram_private_v1_pressure_worker_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_gui_model_normal_controls.
add_executable(flitz_ram_private_v1_gui_model_normal_controls
  "${repo_root}/research/private_app_cpu/pressure_workspace_gui_model_v1_tests.cpp"
)
block_coverage_profile(flitz_ram_private_v1_gui_model_normal_controls)
set_target_properties(flitz_ram_private_v1_gui_model_normal_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_gui_model_normal_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_gui_model_normal_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_gui_model_normal_controls>")
set_tests_properties(flitz_ram_private_v1_gui_model_normal_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_gui_model_probe_controls.
add_executable(flitz_ram_private_v1_gui_model_probe_controls
  "${repo_root}/research/private_app_cpu/pressure_workspace_gui_model_v1_tests.cpp"
)
block_coverage_profile(flitz_ram_private_v1_gui_model_probe_controls)
target_compile_definitions(flitz_ram_private_v1_gui_model_probe_controls PRIVATE
  FLITZ_PRIVATE_V1_PRESSURE_GUI_MODEL_TEST_PROBE)
set_target_properties(flitz_ram_private_v1_gui_model_probe_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_gui_model_probe_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_gui_model_probe_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_gui_model_probe_controls>")
set_tests_properties(flitz_ram_private_v1_gui_model_probe_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_gui_mailbox_normal_controls.
add_executable(flitz_ram_private_v1_gui_mailbox_normal_controls
  "${repo_root}/research/private_app_cpu/pressure_workspace_gui_mailbox_v1_tests.cpp"
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
  $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
)
block_coverage_profile(flitz_ram_private_v1_gui_mailbox_normal_controls)
target_link_libraries(flitz_ram_private_v1_gui_mailbox_normal_controls PRIVATE
  flitz_ram_private_v1_pressure_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_gui_mailbox_normal_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_gui_mailbox_normal_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_gui_mailbox_normal_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_gui_mailbox_normal_controls>")
set_tests_properties(flitz_ram_private_v1_gui_mailbox_normal_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_gui_mailbox_probe_controls.
add_executable(flitz_ram_private_v1_gui_mailbox_probe_controls
  "${repo_root}/research/private_app_cpu/pressure_workspace_gui_mailbox_v1_tests.cpp"
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
  $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
)
block_coverage_profile(flitz_ram_private_v1_gui_mailbox_probe_controls)
target_compile_definitions(flitz_ram_private_v1_gui_mailbox_probe_controls PRIVATE
  FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE)
target_link_libraries(flitz_ram_private_v1_gui_mailbox_probe_controls PRIVATE
  flitz_ram_private_v1_pressure_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_gui_mailbox_probe_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_gui_mailbox_probe_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_gui_mailbox_probe_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_gui_mailbox_probe_controls>")
set_tests_properties(flitz_ram_private_v1_gui_mailbox_probe_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_gui_transport_policy_normal_controls.
add_executable(flitz_ram_private_v1_gui_transport_policy_normal_controls
  "${repo_root}/research/private_app_cpu/pressure_workspace_gui_native_transport_policy_v1_tests.cpp"
)
block_coverage_profile(flitz_ram_private_v1_gui_transport_policy_normal_controls)
set_target_properties(flitz_ram_private_v1_gui_transport_policy_normal_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_gui_transport_policy_normal_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_gui_transport_policy_normal_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_gui_transport_policy_normal_controls>")
set_tests_properties(flitz_ram_private_v1_gui_transport_policy_normal_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_gui_transport_policy_probe_controls.
add_executable(flitz_ram_private_v1_gui_transport_policy_probe_controls
  "${repo_root}/research/private_app_cpu/pressure_workspace_gui_native_transport_policy_v1_tests.cpp"
)
block_coverage_profile(flitz_ram_private_v1_gui_transport_policy_probe_controls)
target_compile_definitions(flitz_ram_private_v1_gui_transport_policy_probe_controls PRIVATE
  FLITZ_PRIVATE_V1_NATIVE_TRANSPORT_POLICY_TEST_PROBE)
set_target_properties(flitz_ram_private_v1_gui_transport_policy_probe_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_gui_transport_policy_probe_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_gui_transport_policy_probe_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_gui_transport_policy_probe_controls>")
set_tests_properties(flitz_ram_private_v1_gui_transport_policy_probe_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_gui_fake_transport_normal_controls.
add_executable(flitz_ram_private_v1_gui_fake_transport_normal_controls
  "${repo_root}/research/private_app_cpu/pressure_workspace_gui_fake_transport_v1_tests.cpp"
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
  $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
)
block_coverage_profile(flitz_ram_private_v1_gui_fake_transport_normal_controls)
target_link_libraries(flitz_ram_private_v1_gui_fake_transport_normal_controls PRIVATE
  flitz_ram_private_v1_pressure_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_gui_fake_transport_normal_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_gui_fake_transport_normal_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_gui_fake_transport_normal_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_gui_fake_transport_normal_controls>")
set_tests_properties(flitz_ram_private_v1_gui_fake_transport_normal_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_gui_fake_transport_probe_controls.
add_executable(flitz_ram_private_v1_gui_fake_transport_probe_controls
  "${repo_root}/research/private_app_cpu/pressure_workspace_gui_fake_transport_v1_tests.cpp"
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
  $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
)
block_coverage_profile(flitz_ram_private_v1_gui_fake_transport_probe_controls)
target_compile_definitions(flitz_ram_private_v1_gui_fake_transport_probe_controls PRIVATE
  FLITZ_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_TEST_PROBE FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE)
target_link_libraries(flitz_ram_private_v1_gui_fake_transport_probe_controls PRIVATE
  flitz_ram_private_v1_pressure_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_gui_fake_transport_probe_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_gui_fake_transport_probe_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_gui_fake_transport_probe_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_gui_fake_transport_probe_controls>")
set_tests_properties(flitz_ram_private_v1_gui_fake_transport_probe_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_gui_native_shaped_normal_controls.
add_executable(flitz_ram_private_v1_gui_native_shaped_normal_controls
  "${repo_root}/research/private_app_cpu/pressure_workspace_gui_native_shaped_ops_v1_tests.cpp"
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
  $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
)
block_coverage_profile(flitz_ram_private_v1_gui_native_shaped_normal_controls)
target_link_libraries(flitz_ram_private_v1_gui_native_shaped_normal_controls PRIVATE
  flitz_ram_private_v1_pressure_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_gui_native_shaped_normal_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_gui_native_shaped_normal_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_gui_native_shaped_normal_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_gui_native_shaped_normal_controls>")
set_tests_properties(flitz_ram_private_v1_gui_native_shaped_normal_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_private_v1_gui_native_shaped_probe_controls.
add_executable(flitz_ram_private_v1_gui_native_shaped_probe_controls
  "${repo_root}/research/private_app_cpu/pressure_workspace_gui_native_shaped_ops_v1_tests.cpp"
  $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
  $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
)
block_coverage_profile(flitz_ram_private_v1_gui_native_shaped_probe_controls)
target_compile_definitions(flitz_ram_private_v1_gui_native_shaped_probe_controls PRIVATE
  FLITZ_PRIVATE_V1_NATIVE_SHAPED_TEST_PROBE)
target_link_libraries(flitz_ram_private_v1_gui_native_shaped_probe_controls PRIVATE
  flitz_ram_private_v1_pressure_normal
  flitz_ram_private_v1_store_normal
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_private_v1_gui_native_shaped_probe_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_private_v1_gui_native_shaped_probe_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_private_v1_gui_native_shaped_probe_controls COMMAND
  "$<TARGET_FILE:flitz_ram_private_v1_gui_native_shaped_probe_controls>")
set_tests_properties(flitz_ram_private_v1_gui_native_shaped_probe_controls PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)

# Original donor target flitz_ram_paid_record_lane_v1.
add_library(flitz_ram_paid_record_lane_v1 STATIC
  "${repo_root}/research/common_cpu_block/owned_paid_record_lane_v1.cpp"
)
block_coverage_profile(flitz_ram_paid_record_lane_v1)
target_include_directories(flitz_ram_paid_record_lane_v1 PRIVATE
  "${repo_root}/research/common_cpu_block"
  "${repo_root}/research/private_app_cpu/owned_clean_phrase")
target_link_libraries(flitz_ram_paid_record_lane_v1 PRIVATE
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_paid_record_lane_v1 PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")

# Original donor target flitz_ram_paid_record_lane_v1_controls.
add_executable(flitz_ram_paid_record_lane_v1_controls
  "${repo_root}/research/common_cpu_block/test_owned_paid_record_lane_v1.cpp"
)
block_coverage_profile(flitz_ram_paid_record_lane_v1_controls)
target_include_directories(flitz_ram_paid_record_lane_v1_controls PRIVATE
  "${repo_root}/research/common_cpu_block"
  "${repo_root}/research/private_app_cpu/owned_clean_phrase")
target_link_libraries(flitz_ram_paid_record_lane_v1_controls PRIVATE
  flitz_ram_paid_record_lane_v1
  flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_paid_record_lane_v1_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_link_options(flitz_ram_paid_record_lane_v1_controls PRIVATE -fno-lto)
add_test(NAME flitz_ram_paid_record_lane_v1_KAT COMMAND
  "$<TARGET_FILE:flitz_ram_paid_record_lane_v1_controls>" "KAT")
set_tests_properties(flitz_ram_paid_record_lane_v1_KAT PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 480 LABELS correctness RUN_SERIAL TRUE)
add_test(NAME flitz_ram_paid_record_lane_v1_CASE0 COMMAND
  "$<TARGET_FILE:flitz_ram_paid_record_lane_v1_controls>" "CASE0")
set_tests_properties(flitz_ram_paid_record_lane_v1_CASE0 PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 480 LABELS correctness RUN_SERIAL TRUE)
add_test(NAME flitz_ram_paid_record_lane_v1_CASE1 COMMAND
  "$<TARGET_FILE:flitz_ram_paid_record_lane_v1_controls>" "CASE1")
set_tests_properties(flitz_ram_paid_record_lane_v1_CASE1 PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 480 LABELS correctness RUN_SERIAL TRUE)
add_test(NAME flitz_ram_paid_record_lane_v1_CASE2 COMMAND
  "$<TARGET_FILE:flitz_ram_paid_record_lane_v1_controls>" "CASE2")
set_tests_properties(flitz_ram_paid_record_lane_v1_CASE2 PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 480 LABELS correctness RUN_SERIAL TRUE)
add_test(NAME flitz_ram_paid_record_lane_v1_CASE3 COMMAND
  "$<TARGET_FILE:flitz_ram_paid_record_lane_v1_controls>" "CASE3")
set_tests_properties(flitz_ram_paid_record_lane_v1_CASE3 PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 480 LABELS correctness RUN_SERIAL TRUE)
add_test(NAME flitz_ram_paid_record_lane_v1_CASE4 COMMAND
  "$<TARGET_FILE:flitz_ram_paid_record_lane_v1_controls>" "CASE4")
set_tests_properties(flitz_ram_paid_record_lane_v1_CASE4 PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 480 LABELS correctness RUN_SERIAL TRUE)
add_test(NAME flitz_ram_paid_record_lane_v1_CASE5 COMMAND
  "$<TARGET_FILE:flitz_ram_paid_record_lane_v1_controls>" "CASE5")
set_tests_properties(flitz_ram_paid_record_lane_v1_CASE5 PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 480 LABELS correctness RUN_SERIAL TRUE)
add_test(NAME flitz_ram_paid_record_lane_v1_CASE6 COMMAND
  "$<TARGET_FILE:flitz_ram_paid_record_lane_v1_controls>" "CASE6")
set_tests_properties(flitz_ram_paid_record_lane_v1_CASE6 PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 480 LABELS correctness RUN_SERIAL TRUE)
add_test(NAME flitz_ram_paid_record_lane_v1_CASE7 COMMAND
  "$<TARGET_FILE:flitz_ram_paid_record_lane_v1_controls>" "CASE7")
set_tests_properties(flitz_ram_paid_record_lane_v1_CASE7 PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 480 LABELS correctness RUN_SERIAL TRUE)
add_test(NAME flitz_ram_paid_record_lane_v1_CASE8 COMMAND
  "$<TARGET_FILE:flitz_ram_paid_record_lane_v1_controls>" "CASE8")
set_tests_properties(flitz_ram_paid_record_lane_v1_CASE8 PROPERTIES
  WORKING_DIRECTORY "${binary_dir}" TIMEOUT 480 LABELS correctness RUN_SERIAL TRUE)

