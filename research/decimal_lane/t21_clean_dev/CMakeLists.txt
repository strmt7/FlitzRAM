cmake_minimum_required(VERSION 3.25)

# Original exact explicit clean T21 D/P/Q correctness only. No product defaults.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" source_dir)
file(REAL_PATH "${source_dir}/../../.." repo_root)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" binary_dir)
string(FIND "${binary_dir}/" "${repo_root}/" inside_repo)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL source_dir
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL binary_dir
   OR inside_repo EQUAL 0)
  message(FATAL_ERROR
    "Select this standalone source and a fresh canonical external build.")
endif()

option(FLITZ_RAM_ENABLE_T21_CLEAN_PROFILE_DEV
  "Admit the separate explicit original clean T21 D/P/Q controls" OFF)
if(NOT FLITZ_RAM_ENABLE_T21_CLEAN_PROFILE_DEV)
  message(FATAL_ERROR
    "Explicit standalone development opt-in required; not a product mode.")
endif()
project(FlitzRamT21CleanProfileDev LANGUAGES CXX)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
   OR NOT CMAKE_CXX_COMPILER_VERSION VERSION_EQUAL "14.2.0"
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$"
   OR CMAKE_CONFIGURATION_TYPES
   OR NOT CMAKE_BUILD_TYPE STREQUAL ""
   OR NOT CMAKE_CXX_FLAGS STREQUAL ""
   OR CMAKE_INTERPROCEDURAL_OPTIMIZATION)
  message(FATAL_ERROR
    "Select the separately qualified x64 GNU 14.2.0 direct profile, "
    "no default build flags or LTO."
  )
endif()
option(FLITZ_RAM_T21_CLEAN_PROFILE_SANITIZERS
  "Select separate ASan/UBSan controls" OFF)

# Require a canonical source role and its exact extent and SHA-256.
function(require_exact_role name extent digest)
  set(path "${repo_root}/${name}")
  file(REAL_PATH "${path}" canonical)
  if(NOT canonical STREQUAL path OR IS_SYMLINK "${path}"
       OR NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
    message(FATAL_ERROR "Exact original ordinary source role required.")
  endif()
  file(SIZE "${path}" observed_extent)
  file(SHA256 "${path}" observed_digest)
  if(NOT observed_extent EQUAL extent OR NOT observed_digest STREQUAL digest)
    message(FATAL_ERROR
      "Original source role changed; requalification required.")
  endif()
endfunction()

require_exact_role(
  "research/decimal_lane/adaptive_context/adaptive_context_frame.hpp" 11466
    "467eb3d021385715954c74b1a15427eb105045836ded53ef49e6c869bac44214")
require_exact_role(
  "research/decimal_lane/adaptive_context/adaptive_context_oracle.hpp" 8623
    "3bd7c03ced28c426d79825a7c0524b01f21dafafa47c945238728f420feb48fa")
require_exact_role(
  "research/decimal_lane/adaptive_context/adaptive_context_reference.hpp" 12733
    "50f78e3cb3cd75c565a781cab3207ef5433b2b7d672f05e6eb2c2fb6b7340e3b")
require_exact_role(
  "research/decimal_lane/adaptive_context/phrase_dependency_profile.hpp" 1308
    "5add6c1f5de679dbb35c6751b99e6519162eac5ecc17c6c338f1f1a9d5e604e6")
require_exact_role(
  "research/decimal_lane/distance_class/distance_class_frame.hpp" 10141
    "107561a169f5a868f2f33cd60d7bf8eb99f0e66ee0e2dac31a3d47e69a412eb2")
require_exact_role(
  "research/decimal_lane/distance_class/distance_class_frame_oracle.hpp" 9676
    "e76ba9df0ff363f2b89afd06eee182d2f93b215a6706fc937f330b7ed5daa535")
require_exact_role(
  "research/decimal_lane/distance_class/distance_class_frame_tests.cpp" 16595
    "131ae90400606862d18e667fecef3d8f6077ae27e3537ee0eae834c438820532")
require_exact_role(
  "research/decimal_lane/distance_class/distance_class_oracle.hpp" 6449
    "d32144022627e4e8310f1ce435133a7af199d0fe498a1333bcaa6ceee8fffcd3")
require_exact_role(
  "research/decimal_lane/distance_class/distance_class_reference.hpp" 9457
    "4d290de20e4d91de21b0d18d4fba02bfbd70f9b420c949bc46a001df01326a09")
require_exact_role(
  "research/decimal_lane/distance_tail_stripe/distance_tail_stripe.hpp" 6152
    "0e9b488c66103150e9427693c7fa92767fa8369aa154eff224291cd7c1947373")
require_exact_role(
  "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame.hpp"
  7945
    "05927b61ac58018294d712f7a531dbf677d6178eb0d68de08ed6c21f44a69f12")
require_exact_role("research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame_oracle.hpp" 7175
    "1ab9d054c9bc3b23d18af39e62a86e104624ce2ad14fd8cec9945cd8c949c648")
require_exact_role("research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame_tests.cpp" 24315
    "77f755ce468a7a24c37f8b2448914911884f45cb718dbcf91f3633780ee9898d")
require_exact_role(
  "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_oracle.hpp"
  5283
    "067d9716e751c71ea1d63b84258eb58e805e0028e026a7b55cd60189b5ca84ce")
require_exact_role(
  "research/decimal_lane/tail_significance/tail_significance_frame.hpp" 9903
    "a1a01f631f2e5da1d4aa7397d6ea10f6b552dbb2f689184cd2ce9c186c1f4b78")
require_exact_role(
  "research/decimal_lane/tail_significance/tail_significance_frame_oracle.hpp"
  8669
    "ce8d6950b194bc9b497214266addbbb34bf92a1a744a6aa553f362ac43309267")
require_exact_role(
  "research/decimal_lane/tail_significance/tail_significance_frame_tests.cpp"
  20961
    "9102243dbc3ab1603bd6769de6a94cc4a4c560d57e031f4535c85e28b133dd03")
require_exact_role(
  "research/decimal_lane/tail_significance/tail_significance_oracle.hpp" 13397
    "0bef3a1c2cd981cb69ffd8cde3abac101a888e88b79914ed4095dd9cd9b6dab9")
require_exact_role(
  "research/decimal_lane/tail_significance/tail_significance_reference.hpp"
  15002
    "859fabf96ff88c6ff7adc6b60d342f030d7d6e26e2ed13934500b62301dfed10")
require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp"
  22230
    "cf21ef973b481e3ff59ebf24a4a97cfc4a92f23048836ea511fb22c6e8df673b")
require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_wire_primitives.hpp" 2199
    "9e2cb1dde3919306bb7dedcd53ff7d7bc8517b92964607aead5f2224a94e77e9")

# Exact standalone compile profile: the prior
# legacy include branch is not selected.
function(add_clean_control name source)
  add_executable(${name} "${repo_root}/${source}")
  target_compile_features(${name} PRIVATE cxx_std_20)
  target_compile_definitions(${name} PRIVATE FLITZ_RAM_CLEAN_PHRASE_PROFILE=1)
  target_include_directories(${name} PRIVATE
        "${repo_root}"
        "${repo_root}/research/decimal_lane/adaptive_context"
        "${repo_root}/research/decimal_lane/distance_class"
        "${repo_root}/research/decimal_lane/distance_tail_stripe"
        "${repo_root}/research/decimal_lane/tail_significance"
        "${repo_root}/research/private_app_cpu/owned_clean_phrase")
  set_target_properties(${name} PROPERTIES CXX_EXTENSIONS OFF
        INTERPROCEDURAL_OPTIMIZATION FALSE RUNTIME_OUTPUT_DIRECTORY
    "${binary_dir}"
  )
  target_compile_options(${name} PRIVATE -Wall -Wextra -Wpedantic -Wconversion
        -Wsign-conversion -Wshadow -Werror -fno-lto)
  target_link_options(${name} PRIVATE -fno-lto)
  if(FLITZ_RAM_T21_CLEAN_PROFILE_SANITIZERS)
    target_compile_options(${name} PRIVATE -O1 -g -fsanitize=address,undefined
            -fno-omit-frame-pointer -fno-sanitize-recover=all)
    target_link_options(${name} PRIVATE -fsanitize=address,undefined
      -fno-sanitize-recover=all)
  else()
    target_compile_options(${name} PRIVATE -O2)
  endif()
  add_test(NAME ${name} COMMAND "$<TARGET_FILE:${name}>")
  set_tests_properties(${name} PROPERTIES WORKING_DIRECTORY "${binary_dir}"
    TIMEOUT 120 LABELS correctness)
endfunction()

enable_testing()
add_clean_control(flitz_ram_t21_d_clean_controls
    "research/decimal_lane/distance_class/distance_class_frame_tests.cpp")
add_clean_control(flitz_ram_t21_p_clean_controls
    "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame_tests.cpp")
add_clean_control(flitz_ram_t21_q_clean_controls
    "research/decimal_lane/tail_significance/tail_significance_frame_tests.cpp")
# No product, archive, install, device, package, supplier or default target.
# Direct compiler fixtures are separately
# verified; CMake invocation remains unobserved.
