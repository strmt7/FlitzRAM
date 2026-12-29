cmake_minimum_required(VERSION 3.25)

# Standalone opt-in correctness only; never initialize a Windows project.
if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "Select a separately qualified GNU/Linux research host.")
endif()
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" STANDALONE_SOURCE)
file(REAL_PATH "${STANDALONE_SOURCE}/.." SOURCE_DIR)
file(REAL_PATH "${STANDALONE_SOURCE}/../../.." REPO_ROOT)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" BINARY_DIR)
string(FIND "${BINARY_DIR}/" "${REPO_ROOT}/" INSIDE_REPO)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL STANDALONE_SOURCE
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL BINARY_DIR
   OR INSIDE_REPO EQUAL 0)
  message(FATAL_ERROR "Select the exact standalone external build directory.")
endif()
option(FLITZ_RAM_ENABLE_LANE_LAG_EQUIVALENCE_DEV
  "Admit separate exact lane-lag equivalence correctness controls" OFF)
if(NOT FLITZ_RAM_ENABLE_LANE_LAG_EQUIVALENCE_DEV)
  message(FATAL_ERROR "Explicit opt-in lane-lag equivalence is required.")
endif()
project(FlitzRamLaneLagEquivalenceResearch LANGUAGES CXX)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
  message(FATAL_ERROR "Select a separate x64 GNU/Linux research build.")
endif()
option(FLITZ_RAM_LANE_LAG_EQUIVALENCE_SANITIZERS
  "Enable separate ASan/UBSan correctness controls" OFF)

# Verify the retained canonical role and its exact extent and SHA-256.
function(require_exact_role path extent digest)
  file(REAL_PATH "${path}" CANONICAL)
  if(NOT CANONICAL STREQUAL path OR IS_SYMLINK "${path}"
     OR NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
    message(FATAL_ERROR "Exact ordinary research donor required.")
  endif()
  file(SIZE "${path}" OBSERVED_EXTENT)
  file(SHA256 "${path}" OBSERVED_DIGEST)
  if(NOT OBSERVED_EXTENT EQUAL extent OR NOT OBSERVED_DIGEST STREQUAL digest)
    message(FATAL_ERROR "Research donor changed; requalification required.")
  endif()
endfunction()
require_exact_role(
  "${REPO_ROOT}/research/adaptive_page/adaptive_page.hpp"
  12501
  "66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8"
)
require_exact_role(
  "${REPO_ROOT}/research/adaptive_page/lane_lag_equivalence_v1_tests.cpp"
  55215
  "ee3dbfb4c50a074b9eb0d052ad854a4365fdc0750e96de6d053bdf7fd61f3027"
)
require_exact_role(
  "${REPO_ROOT}/research/adaptive_page/lane_lag_equivalence_v1.hpp"
  5214
  "3413991330c8e11c77ba1528e6da48deaba0dbf4a4ed1805066c361d617c9cb7"
)
require_exact_role(
  "${REPO_ROOT}/research/adaptive_page/lane_lag_page.hpp"
  15224
  "8251317203e72cafa2b3ce94bd60c12e1cf450fb56c0aaccdaed594007452181"
)
require_exact_role(
  "${REPO_ROOT}/research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp"
  4031
  "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d"
)
add_executable(flitz_ram_lane_lag_equivalence_normal
  "${SOURCE_DIR}/lane_lag_equivalence_v1_tests.cpp")
add_executable(flitz_ram_lane_lag_equivalence_probe
  "${SOURCE_DIR}/lane_lag_equivalence_v1_tests.cpp")
target_compile_definitions(flitz_ram_lane_lag_equivalence_probe
  PRIVATE FLITZ_RAM_LANE_LAG_EQUIVALENCE_TEST_PROBE)
enable_testing()
foreach(target IN ITEMS
  flitz_ram_lane_lag_equivalence_normal
  flitz_ram_lane_lag_equivalence_probe
)
  target_compile_features(${target} PRIVATE cxx_std_20)
  set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF)
  target_compile_options(${target} PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror
    -fno-lto)
  target_link_options(${target} PRIVATE -fno-lto)
  if(FLITZ_RAM_LANE_LAG_EQUIVALENCE_SANITIZERS)
    target_compile_options(${target} PRIVATE
      -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
      -fno-sanitize-recover=all)
    target_link_options(${target} PRIVATE
      -fsanitize=address,undefined -fno-sanitize-recover=all)
  else()
    target_compile_options(${target} PRIVATE -O2)
  endif()
  add_test(NAME ${target} COMMAND "$<TARGET_FILE:${target}>")
  set_tests_properties(${target} PROPERTIES TIMEOUT 300 LABELS correctness)
  if(FLITZ_RAM_LANE_LAG_EQUIVALENCE_SANITIZERS)
    set_tests_properties(${target} PROPERTIES
      ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0")
  endif()
endforeach()
# No generated owner derivative, inner codec call, install, native or default.
