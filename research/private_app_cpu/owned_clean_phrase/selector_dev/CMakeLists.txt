cmake_minimum_required(VERSION 3.25)

# Original conservative exact suffix selector
# correctness only. No product defaults.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" source_dir)
file(REAL_PATH "${source_dir}/../../../.." repo_root)
file(REAL_PATH "${source_dir}/.." phrase_dir)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" binary_dir)
string(FIND "${binary_dir}/" "${repo_root}/" inside_repo)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL source_dir
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL binary_dir
   OR inside_repo EQUAL 0)
  message(FATAL_ERROR
    "Select this standalone source and a fresh canonical external build.")
endif()

option(FLITZ_RAM_ENABLE_CLEAN_SUFFIX_SELECTOR_DEV
  "Admit separate original conservative suffix selector controls" OFF)
if(NOT FLITZ_RAM_ENABLE_CLEAN_SUFFIX_SELECTOR_DEV)
  message(FATAL_ERROR
    "Explicit standalone development opt-in required; not a product mode.")
endif()
project(FlitzRamOwnedCleanSuffixSelectorDev LANGUAGES CXX)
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
option(FLITZ_RAM_CLEAN_SUFFIX_SELECTOR_SANITIZERS
  "Select separate ASan/UBSan controls" OFF)

# Require a canonical source role and its exact extent and SHA-256.
function(require_exact_role name extent digest)
  set(path "${phrase_dir}/${name}")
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

require_exact_role("owned_phrase_primitives.hpp" 22230
    "cf21ef973b481e3ff59ebf24a4a97cfc4a92f23048836ea511fb22c6e8df673b")
require_exact_role("owned_suffix_proof.hpp" 10515
    "7613f1265bdb6021153e806e7f489ea5808344b8b18a28b6afacbfc9633ebcd4")
require_exact_role("owned_suffix_selector.hpp" 5248
    "c8ab1ba470712cde34456990cd34cf08324856142b75d694245b44375858c035")
require_exact_role("owned_suffix_selector_tests.cpp" 19112
    "143cb2bdbf13bd579a2fc0ce986d8139cc0e3983d02bb93d4952ff915de5d2bd")
require_exact_role("owned_v2_sha256.hpp" 4031
    "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d")

add_executable(flitz_ram_owned_clean_suffix_selector_controls
    "${phrase_dir}/owned_suffix_selector_tests.cpp")
target_compile_features(flitz_ram_owned_clean_suffix_selector_controls PRIVATE
  cxx_std_20)
set_target_properties(flitz_ram_owned_clean_suffix_selector_controls PROPERTIES
    CXX_EXTENSIONS OFF
    INTERPROCEDURAL_OPTIMIZATION FALSE
    RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
target_compile_options(flitz_ram_owned_clean_suffix_selector_controls PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror
  -fno-lto)
target_link_options(flitz_ram_owned_clean_suffix_selector_controls PRIVATE
  -fno-lto)
if(FLITZ_RAM_CLEAN_SUFFIX_SELECTOR_SANITIZERS)
  target_compile_options(flitz_ram_owned_clean_suffix_selector_controls PRIVATE
        -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
    -fno-sanitize-recover=all)
  target_link_options(flitz_ram_owned_clean_suffix_selector_controls PRIVATE
        -fsanitize=address,undefined -fno-sanitize-recover=all)
else()
  target_compile_options(flitz_ram_owned_clean_suffix_selector_controls PRIVATE
    -O2)
endif()

# Original fixed directed synthetic fixtures; no codecs, owner, corpus, device,
# product, install or package target. CMake invocation is separately qualified.
enable_testing()
add_test(NAME owned_clean_suffix_selector_controls
    COMMAND "$<TARGET_FILE:flitz_ram_owned_clean_suffix_selector_controls>")
set_tests_properties(owned_clean_suffix_selector_controls
    PROPERTIES WORKING_DIRECTORY "${binary_dir}" TIMEOUT 120 LABELS correctness)
