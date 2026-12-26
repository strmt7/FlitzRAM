cmake_minimum_required(VERSION 3.25)

# Standalone opt-in correctness witness. The repository and any existing
# build remain untouched by the private fixture-generation step below.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" source_dir)
file(REAL_PATH "${source_dir}/.." adaptive_dir)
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

project(FlitzRamDedupResearch LANGUAGES CXX)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
    message(FATAL_ERROR "Select a separate x64 GNU/Linux research build.")
endif()
if(CMAKE_CONFIGURATION_TYPES)
    message(FATAL_ERROR "Select a single-configuration research build.")
endif()

option(FLITZ_RAM_A8_SANITIZERS
       "Enable the separate ASan/UBSan correctness witness" OFF)
find_package(Python3 3.13 REQUIRED COMPONENTS Interpreter)

function(require_exact_role path extent digest)
    file(REAL_PATH "${path}" canonical)
    if(NOT canonical STREQUAL path OR IS_SYMLINK "${path}"
       OR NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
        message(FATAL_ERROR "Exact ordinary research donor required.")
    endif()
    file(SIZE "${path}" observed_extent)
    if(NOT observed_extent EQUAL extent)
        message(FATAL_ERROR "Research donor extent changed.")
    endif()
    file(SHA256 "${path}" observed_digest)
    if(NOT observed_digest STREQUAL digest)
        message(FATAL_ERROR "Research donor changed; requalification required.")
    endif()
endfunction()

set(fixture_directory "${binary_dir}/private-fixture")
if(EXISTS "${fixture_directory}" OR IS_SYMLINK "${fixture_directory}")
    message(FATAL_ERROR "Fresh fixture directory required; no overwrite.")
endif()
set(buffer "${adaptive_dir}/owned_adaptive_buffer.hpp")
require_exact_role(
    "${buffer}" 13051
    "5802df0fc9d52a094521f831e35ee3710d2bbee4b9406ce51106fe118ca4586b")

set(roles
    "${adaptive_dir}/adaptive_page.hpp"
    "${adaptive_dir}/owned_adaptive_page.hpp"
    "${adaptive_dir}/owned_adaptive_arena.hpp"
    "${source_dir}/deduplicated_adaptive_arena.hpp"
    "${source_dir}/deduplicated_adaptive_arena_contract.cpp")
set(extents 12501 122892 13064 19651 16044)
set(digests
    "66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8"
    "5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd"
    "2851f2a9956775551936722f00d269736035df136949e99829c88cd921ab4f78"
    "3b771e7a1139141d71ed13e3f2c01ad2f5dbc11107c1ffa6bb0e656c176184e1"
    "96ab81ddbeb6c0aa675df40392b4a9133fa13c3a76b9e9e3254ca41e7caecaf0")
foreach(index RANGE 0 4)
    list(GET roles "${index}" role)
    list(GET extents "${index}" extent)
    list(GET digests "${index}" digest)
    require_exact_role("${role}" "${extent}" "${digest}")
endforeach()
require_exact_role(
    "${source_dir}/run_fixture.py" 11535
    "ee479cfaa82e48c4f04a5c9d440aadf387569ae640a100eb53987d81c9e0a08a")
require_exact_role(
    "${source_dir}/fixture-prereg.json" 12561
    "d849bc9e9fc42439203797d03d08375d9f8952822db761ccaa565bc302522823")

file(READ "${buffer}" buffer_text)
set(anchor "    friend class AnchoredAdaptiveArena; // Closed arena alias admission only.\n")
set(friend
    "    friend class DeduplicatedAdaptiveArena; // Closed immutable dedup arena alias admission only.\n")
string(FIND "${buffer_text}" "${anchor}" anchor_at)
string(FIND "${buffer_text}" "${friend}" existing_friend)
if(anchor_at LESS 0 OR NOT existing_friend EQUAL -1)
    message(FATAL_ERROR "Exact private fixture insertion required.")
endif()
string(REPLACE "${anchor}" "${anchor}${friend}" derived "${buffer_text}")
string(LENGTH "${buffer_text}" buffer_length)
string(LENGTH "${derived}" derived_length)
string(SHA256 derived_digest "${derived}")
if(NOT buffer_length EQUAL 13051 OR NOT derived_length EQUAL 13149
   OR NOT derived_digest STREQUAL
       "b08405b612e0df29b5d885fffac5cf718c71d9d3679d1ee7e233d79b2ff48fb9")
    message(FATAL_ERROR "Private buffer fixture derivative mismatch.")
endif()
string(REPLACE "${friend}" "" inverse "${derived}")
if(NOT inverse STREQUAL buffer_text)
    message(FATAL_ERROR "Private buffer fixture inverse mismatch.")
endif()

# Copy the six exact C++ roles into the fresh binary directory only. This
# keeps quoted includes on the private derivative, not the canonical header.
file(MAKE_DIRECTORY "${fixture_directory}")
file(CHMOD "${fixture_directory}" PERMISSIONS
    OWNER_READ OWNER_WRITE OWNER_EXECUTE)
foreach(index RANGE 0 4)
    list(GET roles "${index}" role)
    list(GET extents "${index}" extent)
    list(GET digests "${index}" digest)
    get_filename_component(name "${role}" NAME)
    file(COPY_FILE "${role}" "${fixture_directory}/${name}")
    require_exact_role("${fixture_directory}/${name}" "${extent}" "${digest}")
    require_exact_role("${role}" "${extent}" "${digest}")
endforeach()
set(temporary "${fixture_directory}/buffer.pending")
set(generated "${fixture_directory}/owned_adaptive_buffer.hpp")
file(WRITE "${temporary}" "${derived}")
require_exact_role(
    "${temporary}" 13149
    "b08405b612e0df29b5d885fffac5cf718c71d9d3679d1ee7e233d79b2ff48fb9")
file(RENAME "${temporary}" "${generated}" RESULT rename_result NO_REPLACE)
if(NOT rename_result STREQUAL "0")
    message(FATAL_ERROR "Private buffer fixture was not published.")
endif()
require_exact_role(
    "${generated}" 13149
    "b08405b612e0df29b5d885fffac5cf718c71d9d3679d1ee7e233d79b2ff48fb9")
require_exact_role(
    "${buffer}" 13051
    "5802df0fc9d52a094521f831e35ee3710d2bbee4b9406ce51106fe118ca4586b")
unset(buffer_text)
unset(derived)
unset(inverse)

file(COPY_FILE "${source_dir}/run_fixture.py" "${fixture_directory}/run_fixture.py")
require_exact_role(
    "${fixture_directory}/run_fixture.py" 11535
    "ee479cfaa82e48c4f04a5c9d440aadf387569ae640a100eb53987d81c9e0a08a")
require_exact_role(
    "${source_dir}/run_fixture.py" 11535
    "ee479cfaa82e48c4f04a5c9d440aadf387569ae640a100eb53987d81c9e0a08a")

add_executable(
    flitz_ram_a8_dedup_fixture
    "${fixture_directory}/deduplicated_adaptive_arena_contract.cpp")
target_include_directories(flitz_ram_a8_dedup_fixture PRIVATE "${fixture_directory}")
target_compile_features(flitz_ram_a8_dedup_fixture PRIVATE cxx_std_20)
set_target_properties(flitz_ram_a8_dedup_fixture PROPERTIES
    CXX_EXTENSIONS OFF
    RUNTIME_OUTPUT_DIRECTORY "${fixture_directory}")
target_compile_options(flitz_ram_a8_dedup_fixture PRIVATE
    -Wall -Wextra -Wpedantic -Werror)
set(profile strict)
if(FLITZ_RAM_A8_SANITIZERS)
    set(profile san)
    target_compile_options(flitz_ram_a8_dedup_fixture PRIVATE
        -O1 -g -fsanitize=address,undefined
        -fno-omit-frame-pointer -fno-sanitize-recover=all)
    target_link_options(flitz_ram_a8_dedup_fixture PRIVATE
        -fsanitize=address,undefined -fno-sanitize-recover=all)
else()
    target_compile_options(flitz_ram_a8_dedup_fixture PRIVATE -O2)
endif()

enable_testing()
add_test(NAME flitz_ram_a8_dedup_fixture
    COMMAND "${Python3_EXECUTABLE}" -I -S -B
        "${fixture_directory}/run_fixture.py"
        "$<TARGET_FILE:flitz_ram_a8_dedup_fixture>" "${profile}")
set_tests_properties(flitz_ram_a8_dedup_fixture PROPERTIES
    WORKING_DIRECTORY "${fixture_directory}"
    TIMEOUT 1500 LABELS correctness)
