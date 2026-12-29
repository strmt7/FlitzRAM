cmake_minimum_required(VERSION 3.25)

# Require the exact standalone source and a fresh canonical external build
# before project initialization. This experiment is never a subdirectory.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" standalone_source)
file(REAL_PATH "${standalone_source}/.." source_dir)
file(REAL_PATH "${standalone_source}/../../.." repo_root)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" binary_dir)
string(FIND "${binary_dir}/" "${repo_root}/" inside_repo)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL standalone_source
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL binary_dir
   OR inside_repo EQUAL 0)
  message(FATAL_ERROR
        "Select this standalone source and a fresh canonical external build.")
endif()

project(FlitzRamLaneLagResearch LANGUAGES CXX)

# Standalone correctness research only. Never include this directory from a
# default product build or ship the private generated fixture header.
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
  message(FATAL_ERROR "Select a separate x64 GNU/Linux research build.")
endif()

option(FLITZ_RAM_LANE_LAG_SANITIZERS
       "Enable the separate ASan/UBSan correctness witness" OFF)

option(FLITZ_RAM_ENABLE_LANE_LAG_EQUIVALENCE_PROVIDER_DEV
       "Admit separate real-provider equivalence correctness controls" OFF)

# Require a canonical source role and its exact extent and SHA-256.
function(require_exact_role path extent digest)
  file(REAL_PATH "${path}" canonical)
  if(NOT canonical STREQUAL path OR IS_SYMLINK "${path}"
       OR NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
    message(FATAL_ERROR "Exact ordinary research donor required.")
  endif()
  file(SIZE "${path}" observed_extent)
  file(SHA256 "${path}" observed_digest)
  if(NOT observed_extent EQUAL extent OR NOT observed_digest STREQUAL digest)
    message(FATAL_ERROR "Research donor changed; requalification is required.")
  endif()
endfunction()

set(OWNER "${source_dir}/owned_adaptive_page.hpp")
require_exact_role(
    "${OWNER}" 122892
    "5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd")
require_exact_role(
    "${source_dir}/adaptive_page.hpp" 12501
    "66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8")
require_exact_role(
    "${source_dir}/word_page.hpp" 14438
    "2a372eb1f365e1d7cc5abf5b552fafdd53a4c049384a8beb50654be5e64e512c")
require_exact_role(
    "${source_dir}/lane_lag_page.hpp" 15224
    "8251317203e72cafa2b3ce94bd60c12e1cf450fb56c0aaccdaed594007452181")
require_exact_role(
    "${source_dir}/lane_lag_page_controls.hpp" 21084
    "51415bd08d92ee355e62c940d41ba4f5e9766958e725c442ffa472f60c125448")
require_exact_role(
    "${source_dir}/lane_lag_page_samples.hpp" 4114
    "c2029ed98bb7524c8c7e14d67b52cfd22e9bd24352604f0b925d6a12d890c120")
require_exact_role(
    "${source_dir}/lane_lag_page_fixture.cpp" 24007
    "b46f1ceb018446c07bddc5aa67ac3d892c4dd6b985e04fb36cdfdbde49a7e162")

# The optional provider witness reuses the already pinned private derivative.
# Do not read its additional source roles when this option is disabled.
if(FLITZ_RAM_ENABLE_LANE_LAG_EQUIVALENCE_PROVIDER_DEV)
  require_exact_role(
    "${source_dir}/lane_lag_equivalence_v1.hpp"
    5214
    "3413991330c8e11c77ba1528e6da48deaba0dbf4a4ed1805066c361d617c9cb7"
  )
  require_exact_role(
    "${source_dir}/lane_lag_equivalence_provider_join_v1_tests.cpp"
    43790
    "508d961f2f3f5749cbe443f8cb6ac379062fc1bec641b045ee223754f587eafb"
  )
  set(SHA_DONOR_ROOT "${repo_root}/research/private_app_cpu/owned_clean_phrase")
  require_exact_role(
    "${SHA_DONOR_ROOT}/owned_v2_sha256.hpp"
    4031
    "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d"
  )
endif()

set(FIXTURE_DIRECTORY "${binary_dir}/private-fixture")
set(GENERATED "${FIXTURE_DIRECTORY}/lane_lag_fixture_owner.hpp")
set(TEMPORARY "${FIXTURE_DIRECTORY}/owner.pending")
if(EXISTS "${FIXTURE_DIRECTORY}" OR IS_SYMLINK "${FIXTURE_DIRECTORY}"
   OR EXISTS "${source_dir}/lane_lag_fixture_owner.hpp"
   OR IS_SYMLINK "${source_dir}/lane_lag_fixture_owner.hpp")
  message(FATAL_ERROR
        "Fresh fixture directory required; no source clone permitted.")
endif()

file(READ "${OWNER}" owner_text)
set(ANCHOR "class OwnedAdaptivePage final {\n")
set(FRIEND
    "    friend struct PrivateLaneLagFixtureAccess; // Read-only private benchmark witness only.\n")
string(FIND "${owner_text}" "${ANCHOR}" anchor_at)
string(FIND "${owner_text}" "${FRIEND}" existing_friend)
if(anchor_at LESS 0 OR NOT existing_friend EQUAL -1)
  message(FATAL_ERROR "Exact private fixture insertion point required.")
endif()
string(REPLACE "${ANCHOR}" "${ANCHOR}${FRIEND}" derived "${owner_text}")
string(LENGTH "${owner_text}" owner_length)
string(LENGTH "${derived}" derived_length)
string(SHA256 derived_digest "${derived}")
if(NOT owner_length EQUAL 122892 OR NOT derived_length EQUAL 122984
   OR NOT derived_digest STREQUAL
       "3bc6641da538497788138c551a920ce6b0817c247c9457dac70e583c873605d7")
  message(FATAL_ERROR "Private fixture derivative mismatch.")
endif()
string(REPLACE "${FRIEND}" "" inverse "${derived}")
if(NOT inverse STREQUAL owner_text)
  message(FATAL_ERROR "Private fixture inverse mismatch.")
endif()

file(MAKE_DIRECTORY "${FIXTURE_DIRECTORY}")
file(WRITE "${TEMPORARY}" "${derived}")
require_exact_role(
    "${TEMPORARY}" 122984
    "3bc6641da538497788138c551a920ce6b0817c247c9457dac70e583c873605d7")
file(RENAME "${TEMPORARY}" "${GENERATED}" RESULT rename_result NO_REPLACE)
if(NOT rename_result STREQUAL "0")
  message(FATAL_ERROR "Private fixture was not published.")
endif()
require_exact_role(
    "${GENERATED}" 122984
    "3bc6641da538497788138c551a920ce6b0817c247c9457dac70e583c873605d7")
require_exact_role(
    "${OWNER}" 122892
    "5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd")
unset(owner_text)
unset(derived)
unset(inverse)

add_executable(
    flitz_ram_lane_lag_research
    "${source_dir}/lane_lag_page_fixture.cpp")
target_include_directories(flitz_ram_lane_lag_research PRIVATE
    "${source_dir}" "${FIXTURE_DIRECTORY}")
target_compile_features(flitz_ram_lane_lag_research PRIVATE cxx_std_20)
set_target_properties(flitz_ram_lane_lag_research PROPERTIES
    CXX_EXTENSIONS OFF)
target_compile_options(flitz_ram_lane_lag_research PRIVATE
    -Wall -Wextra -Wpedantic -Werror)
if(FLITZ_RAM_LANE_LAG_SANITIZERS)
  target_compile_options(flitz_ram_lane_lag_research PRIVATE
        -O1 -g -fsanitize=address,undefined
        -fno-omit-frame-pointer -fno-sanitize-recover=all)
  target_link_options(flitz_ram_lane_lag_research PRIVATE
        -fsanitize=address,undefined -fno-sanitize-recover=all)
else()
  target_compile_options(flitz_ram_lane_lag_research PRIVATE -O2)
endif()

enable_testing()
add_test(NAME flitz_ram_lane_lag_research
         COMMAND flitz_ram_lane_lag_research)
set_tests_properties(flitz_ram_lane_lag_research PROPERTIES
    TIMEOUT 300 LABELS correctness)
if(FLITZ_RAM_LANE_LAG_SANITIZERS)
  set(SANITIZER_ENVIRONMENT
        "ASAN_OPTIONS=detect_leaks=0:halt_on_error=1"
        "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
  set_tests_properties(flitz_ram_lane_lag_research PROPERTIES
        ENVIRONMENT "${SANITIZER_ENVIRONMENT}")
endif()

# Separate source-only correctness witness; never a production/default target.
if(FLITZ_RAM_ENABLE_LANE_LAG_EQUIVALENCE_PROVIDER_DEV)
  add_executable(
    flitz_ram_lane_lag_equivalence_provider
    "${source_dir}/lane_lag_equivalence_provider_join_v1_tests.cpp"
  )
  target_include_directories(flitz_ram_lane_lag_equivalence_provider PRIVATE
    "${FIXTURE_DIRECTORY}" "${source_dir}"
  )
  target_compile_features(flitz_ram_lane_lag_equivalence_provider
    PRIVATE cxx_std_20
  )
  set_target_properties(flitz_ram_lane_lag_equivalence_provider PROPERTIES
    CXX_EXTENSIONS OFF
  )
  target_compile_options(flitz_ram_lane_lag_equivalence_provider PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror
    -fno-lto
  )
  target_link_options(flitz_ram_lane_lag_equivalence_provider PRIVATE -fno-lto)
  if(FLITZ_RAM_LANE_LAG_SANITIZERS)
    target_compile_options(flitz_ram_lane_lag_equivalence_provider PRIVATE
      -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
      -fno-sanitize-recover=all
    )
    target_link_options(flitz_ram_lane_lag_equivalence_provider PRIVATE
      -fsanitize=address,undefined -fno-sanitize-recover=all
    )
  else()
    target_compile_options(flitz_ram_lane_lag_equivalence_provider PRIVATE -O2)
  endif()
  add_test(NAME flitz_ram_lane_lag_equivalence_provider
    COMMAND "$<TARGET_FILE:flitz_ram_lane_lag_equivalence_provider>"
  )
  set_tests_properties(flitz_ram_lane_lag_equivalence_provider PROPERTIES
    TIMEOUT 300 LABELS correctness
  )
  if(FLITZ_RAM_LANE_LAG_SANITIZERS)
    set_tests_properties(flitz_ram_lane_lag_equivalence_provider PROPERTIES
      ENVIRONMENT "${SANITIZER_ENVIRONMENT}"
    )
  endif()
endif()
