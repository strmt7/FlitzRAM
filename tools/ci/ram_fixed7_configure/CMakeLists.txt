# Original private configured fixed-seven graph; configure only.
# The separate outer custody gate owns source, stock, argv
# and fresh build authority.
cmake_minimum_required(VERSION 3.28)

if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR OR
   NOT CMAKE_BINARY_DIR STREQUAL CMAKE_CURRENT_BINARY_DIR)
  message(FATAL_ERROR "fixed7-top-only")
endif()
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" fixed7_src)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" fixed7_bin)
cmake_path(IS_PREFIX fixed7_src "${fixed7_bin}" NORMALIZE fixed7_inside)
cmake_path(IS_PREFIX fixed7_bin "${fixed7_src}" NORMALIZE fixed7_contains)
if(NOT fixed7_src STREQUAL CMAKE_CURRENT_SOURCE_DIR OR
   NOT fixed7_bin STREQUAL CMAKE_CURRENT_BINARY_DIR OR
   fixed7_inside OR fixed7_contains)
  message(FATAL_ERROR "fixed7-external-canonical")
endif()

if(NOT CMAKE_VERSION STREQUAL "4.5.2" OR
   NOT CMAKE_GENERATOR STREQUAL "Unix Makefiles" OR
   NOT CMAKE_EXPORT_COMPILE_COMMANDS STREQUAL "ON" OR
   NOT CMAKE_TRY_COMPILE_TARGET_TYPE STREQUAL "STATIC_LIBRARY" OR
   NOT DEFINED CMAKE_BUILD_TYPE OR NOT CMAKE_BUILD_TYPE STREQUAL "" OR
   NOT DEFINED CMAKE_CXX_FLAGS OR NOT CMAKE_CXX_FLAGS STREQUAL "" OR
   NOT CMAKE_UNITY_BUILD STREQUAL "OFF")
  message(FATAL_ERROR "fixed7-configure-profile")
endif()
# Both CLI registry controls remain exact OFF even if no package is sought.
# Bind the cache entry and the effective value; never suppress unused warnings.
if(NOT DEFINED CACHE{CMAKE_FIND_USE_PACKAGE_REGISTRY} OR
   NOT DEFINED CACHE{CMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY} OR
   NOT "$CACHE{CMAKE_FIND_USE_PACKAGE_REGISTRY}" STREQUAL "OFF" OR
   NOT "$CACHE{CMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY}" STREQUAL "OFF" OR
   NOT "${CMAKE_FIND_USE_PACKAGE_REGISTRY}" STREQUAL "OFF" OR
   NOT "${CMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY}" STREQUAL "OFF")
  message(FATAL_ERROR "fixed7-registry-policy")
endif()
foreach(fixed7_tool IN ITEMS
        CMAKE_CXX_COMPILER CMAKE_MAKE_PROGRAM CMAKE_AR CMAKE_RANLIB
        CMAKE_CXX_COMPILER_AR CMAKE_CXX_COMPILER_RANLIB)
  if(NOT DEFINED ${fixed7_tool} OR
       NOT IS_ABSOLUTE "${${fixed7_tool}}" OR
       NOT EXISTS "${${fixed7_tool}}" OR
       IS_DIRECTORY "${${fixed7_tool}}")
    message(FATAL_ERROR "fixed7-explicit-stock")
  endif()
endforeach()
# Defense in depth, not a way to admit arbitrary CMake command lines.
foreach(fixed7_forbidden IN ITEMS
        CMAKE_TOOLCHAIN_FILE CMAKE_PROJECT_INCLUDE
        CMAKE_PROJECT_INCLUDE_BEFORE CMAKE_PROJECT_TOP_LEVEL_INCLUDES
        CMAKE_PROJECT_flitz_ram_fixed7_INCLUDE
        CMAKE_PROJECT_flitz_ram_fixed7_INCLUDE_BEFORE
        CMAKE_CXX_COMPILER_LAUNCHER CMAKE_CXX_LINKER_LAUNCHER
        CMAKE_RULE_LAUNCH_COMPILE CMAKE_RULE_LAUNCH_LINK
        CMAKE_USER_MAKE_RULES_OVERRIDE CMAKE_USER_MAKE_RULES_OVERRIDE_CXX
        CMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES CMAKE_SYSROOT
        CMAKE_CXX_COMPILER_TARGET CMAKE_CXX_COMPILER_EXTERNAL_TOOLCHAIN)
  if(DEFINED ${fixed7_forbidden})
    message(FATAL_ERROR "fixed7-unexpected-injection")
  endif()
endforeach()

# Require a canonical fixed-seven source role and its exact source pin.
function(fixed7_exact relative extent digest)
  set(role_path "${fixed7_src}/${relative}")
  if(NOT EXISTS "${role_path}" OR IS_DIRECTORY "${role_path}" OR
       IS_SYMLINK "${role_path}")
    message(FATAL_ERROR "fixed7-source-role")
  endif()
  file(REAL_PATH "${role_path}" role_real)
  if(NOT role_real STREQUAL role_path)
    message(FATAL_ERROR "fixed7-source-alias")
  endif()
  file(SIZE "${role_path}" role_extent)
  file(SHA256 "${role_path}" role_digest)
  if(NOT role_extent STREQUAL extent OR NOT role_digest STREQUAL digest)
    message(FATAL_ERROR "fixed7-source-pin")
  endif()
endfunction()
fixed7_exact("research/adaptive_page/adaptive_page.hpp" 12501
    "66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8")
fixed7_exact("research/adaptive_page/adaptive_page_contract.cpp" 6146
    "c12b30347086667cb6dd4eebdeffba3ebae98a5684bf3c4eb58397ac5831400d")
fixed7_exact("research/adaptive_page/gpu_compact_predecessor.hpp" 9504
    "9994f36bfa8c01718e69e4c0a7e77fbfaef10462861cae6253f770699433d06f")
fixed7_exact("research/adaptive_page/gpu_compact_predecessor_contract.cpp" 10479
    "245318b1308fedabf7588531c7d9e49597fb653791dbc8b5ab4447d5baca43b4")
fixed7_exact("research/adaptive_page/link_peer.cpp" 354
    "95ca9ee5c83db232ed96448e5bdc13bffd55463e0880a2caa8a2b43e760181c8")
fixed7_exact(
  "research/adaptive_page/owned_adaptive_anchor_pool_contract.cpp" 23299
    "6a03f2a5dc062558e0257a3d24ae24b484b14a244147d2431f2ecdfb811cb50a")
fixed7_exact("research/adaptive_page/owned_adaptive_arena.hpp" 13064
    "2851f2a9956775551936722f00d269736035df136949e99829c88cd921ab4f78")
fixed7_exact("research/adaptive_page/owned_adaptive_arena_contract.cpp" 10746
    "9da17e988c661e82418111678989efb270f7fc8170faa23a3c900e40ba5218ec")
fixed7_exact("research/adaptive_page/owned_adaptive_buffer.hpp" 13051
    "5802df0fc9d52a094521f831e35ee3710d2bbee4b9406ce51106fe118ca4586b")
fixed7_exact("research/adaptive_page/owned_adaptive_buffer_contract.cpp" 9029
    "daf375eff1d41d7ec796e9a675f2b03a36335aed279d5079cce3f3f01cbbb80d")
fixed7_exact("research/adaptive_page/owned_adaptive_page.hpp" 122892
    "5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd")
fixed7_exact("research/adaptive_page/owned_adaptive_page_contract.cpp" 73677
    "213c8076e59fcbd07f765c466dbfc5f3ffec0df27d6cc3a591cefda689bb5c45")

project(flitz_ram_fixed7 LANGUAGES CXX)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR
   NOT CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64" OR
   CMAKE_CROSSCOMPILING OR
   NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
  message(FATAL_ERROR "fixed7-host-compiler-profile")
endif()
set(FIXED7_PAGE research/adaptive_page)

add_executable(ram_fixed7_decoder
    "${FIXED7_PAGE}/adaptive_page_contract.cpp"
    "${FIXED7_PAGE}/link_peer.cpp")
add_library(ram_fixed7_buffer OBJECT
    "${FIXED7_PAGE}/owned_adaptive_buffer_contract.cpp")
add_executable(ram_fixed7_owner
    "${FIXED7_PAGE}/owned_adaptive_page_contract.cpp"
    "${FIXED7_PAGE}/owned_adaptive_anchor_pool_contract.cpp"
    $<TARGET_OBJECTS:ram_fixed7_buffer>)
add_executable(ram_fixed7_transport
    "${FIXED7_PAGE}/gpu_compact_predecessor_contract.cpp")
add_executable(ram_fixed7_arena
    "${FIXED7_PAGE}/owned_adaptive_arena_contract.cpp"
    $<TARGET_OBJECTS:ram_fixed7_buffer>)

foreach(fixed7_target IN ITEMS ram_fixed7_decoder ram_fixed7_buffer
        ram_fixed7_owner ram_fixed7_transport ram_fixed7_arena)
  set_target_properties("${fixed7_target}" PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED TRUE
        CXX_EXTENSIONS FALSE
        CXX_SCAN_FOR_MODULES FALSE
        EXCLUDE_FROM_ALL TRUE
        EXPORT_COMPILE_COMMANDS TRUE
        UNITY_BUILD FALSE)
  target_compile_options("${fixed7_target}" PRIVATE
        -Wall -Wextra -Wpedantic -Werror -O2)
endforeach()
# No install, fetch, generated selected C++, custom action, build, link or run.
