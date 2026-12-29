cmake_minimum_required(VERSION 3.25)

# This source is never enrolled from a default or product build.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" standalone_source)
file(REAL_PATH "${standalone_source}/../.." repo_root)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" binary_dir)
cmake_path(IS_PREFIX repo_root "${binary_dir}" NORMALIZE inside_repo)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL standalone_source
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL binary_dir
   OR inside_repo)
  message(FATAL_ERROR
        "Select this standalone source and a fresh canonical external build.")
endif()

project(FlitzRamTilePostcompilerReceiptResearch LANGUAGES CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
  message(FATAL_ERROR "Select a separate x64 GNU/Linux research build.")
endif()

option(FLITZ_RAM_TILE_RECEIPT_SANITIZERS
       "Enable the separate ASan/UBSan correctness witness" OFF)

# Require a canonical source role and its exact extent and SHA-256.
function(require_exact_role name extent digest)
  set(path "${standalone_source}/${name}")
  file(REAL_PATH "${path}" canonical)
  if(NOT canonical STREQUAL path OR IS_SYMLINK "${path}"
       OR NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
    message(FATAL_ERROR "Exact ordinary research source role required.")
  endif()
  file(SIZE "${path}" observed_extent)
  file(SHA256 "${path}" observed_digest)
  if(NOT observed_extent EQUAL extent OR NOT observed_digest STREQUAL digest)
    message(FATAL_ERROR "Research role changed; requalification is required.")
  endif()
endfunction()

require_exact_role("tile_postcompiler_receipt.hpp" 27490
    "1cf1acb3f049222fb553554f2637447fda85affa28f8c4971ecebaa458ac86b0")
require_exact_role("tile_postcompiler_receipt_tests.cpp" 24117
    "ae9badb4ba60330be91db93933f4f575ef06edb14364313dace3ec602f273b49")
require_exact_role("tile_dxil_shape.hpp" 9586
    "a0625bf57a8837594749e00499dc0b14997e4e399567a247af1a25519c63fc38")

add_executable(flitz_ram_tile_postcompiler_receipt_tests
    tile_postcompiler_receipt_tests.cpp)
target_compile_features(
  flitz_ram_tile_postcompiler_receipt_tests PRIVATE cxx_std_20
)
set_target_properties(flitz_ram_tile_postcompiler_receipt_tests PROPERTIES
    CXX_EXTENSIONS OFF)
target_compile_options(flitz_ram_tile_postcompiler_receipt_tests PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror)
if(FLITZ_RAM_TILE_RECEIPT_SANITIZERS)
  target_compile_options(flitz_ram_tile_postcompiler_receipt_tests PRIVATE
        -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie)
  target_link_options(flitz_ram_tile_postcompiler_receipt_tests PRIVATE
        -fsanitize=address,undefined -no-pie)
else()
  target_compile_options(flitz_ram_tile_postcompiler_receipt_tests PRIVATE -O2)
endif()

enable_testing()
add_test(NAME tile_postcompiler_receipt
         COMMAND flitz_ram_tile_postcompiler_receipt_tests)
set_tests_properties(tile_postcompiler_receipt PROPERTIES TIMEOUT 300)
if(FLITZ_RAM_TILE_RECEIPT_SANITIZERS)
  set_tests_properties(tile_postcompiler_receipt PROPERTIES
    ENVIRONMENT
    "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1;UBSAN_OPTIONS=halt_on_error=1"
  )
endif()
