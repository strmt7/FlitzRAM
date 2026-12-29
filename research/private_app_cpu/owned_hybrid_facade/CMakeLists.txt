cmake_minimum_required(VERSION 3.25)

# Independent opt-in development static facade for app-owned volatile memory.
# Existing product/default, root builds and wire modes are untouched.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" source_dir)
file(REAL_PATH "${source_dir}/.." app_dir)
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

option(FLITZ_RAM_ENABLE_HYBRID_STATIC_DEV
  "Admit this standalone development archive" OFF)
if(NOT FLITZ_RAM_ENABLE_HYBRID_STATIC_DEV)
  message(FATAL_ERROR
    "Explicit standalone development opt-in required; not a product mode.")
endif()
project(FlitzRamOwnedHybridStaticDev LANGUAGES CXX)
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
    "Select the separately qualified x64 GNU 14.2.0 research profile, "
    "no default build flags or LTO."
  )
endif()
option(FLITZ_RAM_HYBRID_STATIC_SANITIZERS
  "Select the separate ASan/UBSan development witness" OFF)

# Require a canonical source role and its exact extent and SHA-256.
function(require_exact_role relative extent digest)
  set(path "${repo_root}/${relative}")
  file(REAL_PATH "${path}" canonical)
  if(NOT canonical STREQUAL path OR IS_SYMLINK "${path}"
       OR NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
    message(FATAL_ERROR "Exact ordinary research donor required.")
  endif()
  file(SIZE "${path}" observed_extent)
  file(SHA256 "${path}" observed_digest)
  if(NOT observed_extent EQUAL extent OR NOT observed_digest STREQUAL digest)
    message(FATAL_ERROR "Research donor changed; requalification required.")
  endif()
endfunction()

require_exact_role("research/adaptive_page/adaptive_page.hpp" 12501
    "66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8")
require_exact_role("research/adaptive_page/owned_adaptive_arena.hpp" 13064
    "2851f2a9956775551936722f00d269736035df136949e99829c88cd921ab4f78")
require_exact_role("research/adaptive_page/owned_adaptive_buffer.hpp" 13051
    "5802df0fc9d52a094521f831e35ee3710d2bbee4b9406ce51106fe118ca4586b")
require_exact_role("research/adaptive_page/owned_adaptive_page.hpp" 122892
    "5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd")
require_exact_role(
  "research/decimal_lane/tagged_context/tagged_direct_frame.hpp" 6142
    "5d22ce9f29a5954695ec78a088d58b464a45a035d301eafa4e1451d5667ed800")
require_exact_role(
  "research/decimal_lane/tagged_context/tagged_direct_frame_oracle.hpp" 5299
    "493ac5576526ab7045d4e385148ad5a25435dd23ef5da023ef3454cfb5040eee")
require_exact_role(
  "research/decimal_lane/tagged_context/tagged_context_oracle.hpp" 11164
    "b5c630b3a1f9e18ff6b04ed8694f701a8c9b54da20d27800c127137de733ae90")
require_exact_role(
  "research/decimal_lane/adaptive_context/adaptive_context_reference.hpp" 12733
    "50f78e3cb3cd75c565a781cab3207ef5433b2b7d672f05e6eb2c2fb6b7340e3b")
require_exact_role(
  "research/decimal_lane/adaptive_context/adaptive_context_oracle.hpp" 8623
    "3bd7c03ced28c426d79825a7c0524b01f21dafafa47c945238728f420feb48fa")
require_exact_role(
  "research/decimal_lane/tagged_context/tagged_context_reference.hpp" 11214
    "41eb3a9de6db89ea737977146b8f0e4b2e327abd8b7c7d9d601ce303416d97de")
require_exact_role("research/private_app_cpu/owned_hybrid_block.hpp" 21655
    "dc543b1c55c916319278906d807b96e031a4da422de06fbfda144f672442f21d")
require_exact_role(
  "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api.hpp"
  3545
    "68a7f3427d7d02fd8494e4b4c21cdb714370d9b5a3d327147d181c2ab27d091b")
require_exact_role(
  "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api.cpp"
  11165
    "c3119bb2b13697e22586de2d471e29a0072a9e12ce29932cab3f5948afd40199")
require_exact_role(
  "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_facade_gate.hpp"
  1339
    "f885801e7786f8501db609d4aacf7808e02620dde564cd0dea4972aa648b6a36")
require_exact_role(
"research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api_tests.cpp"
  16923
    "9eaa7d3f31dbb96de8c6398452f0aa55bf78ceac7e107ac0df3a02faa693465e")
# Exactly one implementation TU in the archive; no old global allocation hook.
add_library(flitz_ram_owned_hybrid_static_dev STATIC
    "${source_dir}/owned_hybrid_static_api.cpp")
add_executable(flitz_ram_owned_hybrid_static_controls
    "${source_dir}/owned_hybrid_static_api_tests.cpp")
target_link_libraries(flitz_ram_owned_hybrid_static_controls PRIVATE
  flitz_ram_owned_hybrid_static_dev)
target_compile_features(flitz_ram_owned_hybrid_static_dev PUBLIC cxx_std_20)
target_include_directories(flitz_ram_owned_hybrid_static_dev PUBLIC
  "${source_dir}")

foreach(target IN ITEMS
        flitz_ram_owned_hybrid_static_dev flitz_ram_owned_hybrid_static_controls
)
  target_include_directories("${target}" PRIVATE
        "${repo_root}" "${app_dir}" "${repo_root}/research/adaptive_page"
        "${repo_root}/research/decimal_lane/tagged_context"
        "${repo_root}/research/decimal_lane/adaptive_context" "${source_dir}")
  target_compile_features("${target}" PRIVATE cxx_std_20)
  set_target_properties("${target}" PROPERTIES
        CXX_EXTENSIONS OFF
        INTERPROCEDURAL_OPTIMIZATION FALSE
        RUNTIME_OUTPUT_DIRECTORY "${binary_dir}"
        ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")
  target_compile_options("${target}" PRIVATE
        -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror
        -fno-lto)
  if(target STREQUAL "flitz_ram_owned_hybrid_static_controls")
    target_link_options("${target}" PRIVATE -fno-lto)
  endif()
  if(FLITZ_RAM_HYBRID_STATIC_SANITIZERS)
    target_compile_options("${target}" PRIVATE
            -O1 -g -fsanitize=address,undefined
            -fno-omit-frame-pointer -fno-sanitize-recover=all)
    if(target STREQUAL "flitz_ram_owned_hybrid_static_controls")
      target_link_options("${target}" PRIVATE -fsanitize=address,undefined
        -fno-sanitize-recover=all)
    endif()
  else()
    target_compile_options("${target}" PRIVATE -O2)
  endif()
endforeach()

# Standalone synthetic controls; no install/package/product, native device,
# system-wide memory or timing claim. CMake invocation is separately qualified.
enable_testing()
add_test(NAME owned_hybrid_static_controls
    COMMAND "$<TARGET_FILE:flitz_ram_owned_hybrid_static_controls>")
set_tests_properties(owned_hybrid_static_controls
    PROPERTIES WORKING_DIRECTORY "${binary_dir}" TIMEOUT 120 LABELS correctness)
