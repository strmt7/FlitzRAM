cmake_minimum_required(VERSION 3.25)

# Original standalone portable R7c scalar, inert native-input,
# compiled declaration and PE range correctness only.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" source_dir)
file(REAL_PATH "${source_dir}/../../.." repo_root)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" binary_dir)
string(FIND "${binary_dir}/" "${repo_root}/" inside_repo)
if(CMAKE_HOST_WIN32)
  # Lexical case-fold is not physical-path authority.
  string(TOLOWER "${binary_dir}/" windows_binary)
  string(TOLOWER "${repo_root}/" windows_repo)
  string(TOLOWER "${source_dir}/" windows_source)
  string(FIND "${windows_binary}" "${windows_repo}" windows_inside_repo)
  string(FIND "${windows_binary}" "${windows_source}" windows_inside_source)
  if(windows_inside_repo EQUAL 0 OR windows_inside_source EQUAL 0)
    message(FATAL_ERROR "Windows lexical source/repository alias refused.")
  endif()
  message(FATAL_ERROR
    "Windows HOLD before project: separate physical launcher required.")
endif()
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL source_dir
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL binary_dir OR inside_repo EQUAL 0)
  message(FATAL_ERROR
    "Select this standalone source and a fresh canonical external build.")
endif()
option(FLITZ_RAM_ENABLE_R7C_PORTABLE_SCALAR_DEV
    "Admit separate R7c original portable scalar controls only" OFF)
if(NOT FLITZ_RAM_ENABLE_R7C_PORTABLE_SCALAR_DEV)
  message(FATAL_ERROR
    "Explicit standalone opt-in required; not a native/product mode.")
endif()
option(FLITZ_RAM_R7C_PORTABLE_SCALAR_SANITIZERS
  "Select separate ASan/UBSan controls" OFF)
option(FLITZ_RAM_ENABLE_R7C_COMPILED_DECLARATION_DEV
    "Admit separate original DXBC compiled declaration controls only" OFF)
option(FLITZ_RAM_ENABLE_R7C_PE_EMBEDDED_RANGE_DEV
    "Admit separate original inert PE certificate-table range controls only" OFF
)
option(FLITZ_RAM_ENABLE_R7C_WINTRUST_EXPORT_DECL_DEV
    "Admit separate inert WinTrust PE export declaration controls only" OFF)
if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_GENERATOR STREQUAL "Ninja"
   OR NOT "${CMAKE_GENERATOR_PLATFORM}" STREQUAL ""
   OR NOT "${CMAKE_GENERATOR_TOOLSET}" STREQUAL ""
   OR NOT IS_ABSOLUTE "${CMAKE_CXX_COMPILER}"
   OR NOT IS_ABSOLUTE "${CMAKE_MAKE_PROGRAM}"
   OR NOT IS_ABSOLUTE "${CMAKE_LINKER}"
   OR NOT IS_ABSOLUTE "${CMAKE_AR}"
   OR NOT IS_ABSOLUTE "${CMAKE_RANLIB}")
  message(FATAL_ERROR
    "Separately admitted exact GNU/Ninja/link/archive route only; no discovery."
  )
endif()
project(FlitzRamR7cPortableScalarDev LANGUAGES CXX)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_CXX_COMPILER_ID STREQUAL
  "GNU"
   OR NOT CMAKE_CXX_COMPILER_VERSION VERSION_EQUAL "14.2.0"
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES
  "^(x86_64|AMD64)$"
   OR CMAKE_CROSSCOMPILING OR CMAKE_CONFIGURATION_TYPES OR NOT CMAKE_BUILD_TYPE
  STREQUAL ""
   OR NOT CMAKE_CXX_FLAGS STREQUAL "" OR NOT CMAKE_EXE_LINKER_FLAGS STREQUAL ""
   OR CMAKE_INTERPROCEDURAL_OPTIMIZATION)
  message(FATAL_ERROR
    "Exact x64 GNU14.2 single-configuration profile only; "
    "no default flags or LTO."
  )
endif()

# Require a canonical source role and its exact extent and SHA-256.
function(require_exact_role name extent digest)
  set(path "${repo_root}/${name}")
  file(REAL_PATH "${path}" canonical)
  if(NOT canonical STREQUAL path OR IS_SYMLINK "${path}"
       OR NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
    message(FATAL_ERROR "Exact ordinary original source role required.")
  endif()
  file(SIZE "${path}" observed_extent)
  file(SHA256 "${path}" observed_digest)
  if(NOT observed_extent EQUAL extent OR NOT observed_digest STREQUAL digest)
    message(FATAL_ERROR "Original role changed; requalification required.")
  endif()
endfunction()
require_exact_role("research/tile_rank/hardware_r7c/tile_r7c_fixture.hpp" 9179
    "85e2eeea304c79f7b4bc4187e57f14a17150fb5808095ff19fb540a206371b18")
require_exact_role("research/tile_rank/hardware_r7c/tile_r7c_fixture_tests.cpp"
  14224
    "32a81a0881ccf8c951c44b2049d9cdce6f29d4dfeb704306977f486d17b82a54")
require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp" 4031
    "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d")
require_exact_role("research/tile_rank/tile_rank_shader.hlsl" 18118
    "f09333f0bd5f29d0a7d1798ac991ca3cc6ffc88971b7d9b27c3004cf5c5c4d86")
require_exact_role("research/tile_rank/hardware_r7c/tile_r7c_native_input.hpp"
  5474
    "d24081139bdc95bb8f2fe823e0aae87baecfb78faa54dbb00a442c7f9c72e08b")
require_exact_role(
  "research/tile_rank/hardware_r7c/tile_r7c_native_input_tests.cpp" 6295
    "e06efe61242534721456355a1b7ba3edf605682a41e4cebdf2a0359dd71dd94f")
if(FLITZ_RAM_ENABLE_R7C_COMPILED_DECLARATION_DEV)
  require_exact_role(
    "research/tile_rank/hardware_r7c/tile_r7c_compiled_declaration.hpp" 7205
        "1f80cde43bac2f4f961e49d4b9e91ab821480f3e3fadebf8d61fdf0a228e1a41")
  require_exact_role(
    "research/tile_rank/hardware_r7c/test_tile_r7c_compiled_declaration.cpp"
    27467
        "0f382f38c50a7406cba196d967c656ae835b690710ca85ca42a56dfc8019b615")
endif()
if(FLITZ_RAM_ENABLE_R7C_PE_EMBEDDED_RANGE_DEV)
  require_exact_role(
    "research/tile_rank/hardware_r7c/pe_embedded_range_plan.hpp" 8062
        "f7af8e8ef6f172400b18c9e44ac1cb3550f3ba1f5ae29fafe4d1e7d9518253a0")
  require_exact_role(
    "research/tile_rank/hardware_r7c/test_pe_embedded_range_plan.cpp" 30590
        "9aebc9e6fa3211bc89c0685a9e6d4666dd99133ed018e21a556f0ff29afba705")
endif()
if(FLITZ_RAM_ENABLE_R7C_WINTRUST_EXPORT_DECL_DEV)
  require_exact_role(
    "research/tile_rank/hardware_r7c/wintrust_fixed3_export_decl.hpp" 14466
        "5034933d3e8cc1dd8e6b602c0ebcf00929d8efc4de45aedd12f6a46025a89f36")
  require_exact_role(
    "research/tile_rank/hardware_r7c/wintrust_fixed3_export_decl_tests.cpp"
    42553
        "cb2b698624e7f57f3c98439d47b4ea0d11c910684831c1b31e446d3f7d279b68")
endif()
# The HLSL role is exact inert context, not a compilation input.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
# Define one original C++20 correctness executable and its CTest.
function(add_original_control target source test_name)
  add_executable("${target}" "${source}")
  target_compile_features("${target}" PRIVATE cxx_std_20)
  set_target_properties("${target}" PROPERTIES
        CXX_EXTENSIONS OFF INTERPROCEDURAL_OPTIMIZATION FALSE
    RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
  target_compile_options("${target}" PRIVATE
        -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror
    -fno-lto)
  target_link_options("${target}" PRIVATE -fno-lto)
  if(FLITZ_RAM_R7C_PORTABLE_SCALAR_SANITIZERS)
    target_compile_options("${target}" PRIVATE -O1 -g
            -fsanitize=address,undefined -fno-omit-frame-pointer
      -fno-sanitize-recover=all -fno-pie)
    target_link_options("${target}" PRIVATE
            -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie)
  else()
    target_compile_options("${target}" PRIVATE -O2)
  endif()
  add_test(NAME "${test_name}" COMMAND "$<TARGET_FILE:${target}>")
  set_tests_properties("${test_name}" PROPERTIES
        WORKING_DIRECTORY "${binary_dir}" TIMEOUT 120 LABELS correctness)
  if(FLITZ_RAM_R7C_PORTABLE_SCALAR_SANITIZERS)
    set_tests_properties("${test_name}" PROPERTIES ENVIRONMENT
      "ASAN_OPTIONS=detect_leaks=0")
  endif()
endfunction()
enable_testing()
add_original_control(flitz_ram_r7c_portable_scalar_controls
  tile_r7c_fixture_tests.cpp
    flitz_ram_r7c_portable_scalar_correctness)
add_original_control(flitz_ram_r7c_native_input_inert_controls
  tile_r7c_native_input_tests.cpp
    flitz_ram_r7c_native_input_inert_correctness)
if(FLITZ_RAM_ENABLE_R7C_COMPILED_DECLARATION_DEV)
  add_original_control(flitz_ram_r7c_compiled_declaration_controls
    test_tile_r7c_compiled_declaration.cpp
        flitz_ram_r7c_compiled_declaration_correctness)
endif()
if(FLITZ_RAM_ENABLE_R7C_PE_EMBEDDED_RANGE_DEV)
  add_original_control(flitz_ram_r7c_pe_embedded_range_controls
    test_pe_embedded_range_plan.cpp
        flitz_ram_r7c_pe_embedded_range_correctness)
endif()
if(FLITZ_RAM_ENABLE_R7C_WINTRUST_EXPORT_DECL_DEV)
  add_original_control(flitz_ram_r7c_wintrust_export_decl_controls
    wintrust_fixed3_export_decl_tests.cpp
        flitz_ram_r7c_wintrust_export_decl_correctness)
endif()
# No install, package, supplier download,
# native/physical, product/default or device target.
# Direct source actual is observed;
# CMake/compiler integration remains unqualified.
