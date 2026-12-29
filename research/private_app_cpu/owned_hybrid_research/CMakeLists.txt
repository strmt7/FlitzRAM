cmake_minimum_required(VERSION 3.25)

# Standalone opt-in correctness witness for explicitly app-owned volatile
# memory only. Existing builds, product modes and wire formats are untouched.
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

project(FlitzRamOwnedHybridResearch LANGUAGES CXX)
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
option(FLITZ_RAM_HYBRID_SANITIZERS "Select the separate ASan/UBSan witness" OFF)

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
require_exact_role("research/private_app_cpu/owned_hybrid_block_tests.cpp" 16518
    "8ff1ddc3d3556953faf106e49b8dfa7b404617c52948e713030144fdc534902f")
require_exact_role(
  "research/private_app_cpu/owned_hybrid_block_allocation_fault_fixture.cpp"
  5010
    "2d1661f32ea75e7ed80184c2419bcfc0ec914eb8a695d73c15363619e7cae066")
require_exact_role(
  "research/private_app_cpu/owned_hybrid_block_allocation_fault_hook.cpp" 1456
    "399048b413f33704a7c6c4081bbc6ed1b70585cab05573eb321f033eee1c1633")

add_executable(flitz_ram_owned_hybrid_controls
    "${app_dir}/owned_hybrid_block_tests.cpp")
# Deliberately separate compilation units. The scalar global new/delete
# override belongs only to the fixture executable, never the main controls,
# the app harness, or a product/library target.
add_executable(flitz_ram_owned_hybrid_allocation_fault
    "${app_dir}/owned_hybrid_block_allocation_fault_fixture.cpp"
    "${app_dir}/owned_hybrid_block_allocation_fault_hook.cpp")

foreach(target IN ITEMS
        flitz_ram_owned_hybrid_controls flitz_ram_owned_hybrid_allocation_fault)
  target_compile_features("${target}" PRIVATE cxx_std_20)
  set_target_properties("${target}" PROPERTIES
        CXX_EXTENSIONS OFF
        INTERPROCEDURAL_OPTIMIZATION FALSE
        RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
  target_compile_options("${target}" PRIVATE
        -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror
        -fno-lto)
  target_link_options("${target}" PRIVATE -fno-lto)
  if(FLITZ_RAM_HYBRID_SANITIZERS)
    target_compile_options("${target}" PRIVATE
            -O1 -g -fsanitize=address,undefined
            -fno-omit-frame-pointer -fno-sanitize-recover=all)
    target_link_options("${target}" PRIVATE
            -fsanitize=address,undefined -fno-sanitize-recover=all)
  else()
    target_compile_options("${target}" PRIVATE -O2)
  endif()
endforeach()

# These are original synthetic correctness fixtures, not a package, GPU,
# system-wide memory, timing, natural corpus, product or install target.
enable_testing()
add_test(NAME owned_hybrid_controls
    COMMAND "$<TARGET_FILE:flitz_ram_owned_hybrid_controls>")
add_test(NAME owned_hybrid_allocation_fault
    COMMAND "$<TARGET_FILE:flitz_ram_owned_hybrid_allocation_fault>")
set_tests_properties(owned_hybrid_controls owned_hybrid_allocation_fault
    PROPERTIES WORKING_DIRECTORY "${binary_dir}" TIMEOUT 120 LABELS correctness)
