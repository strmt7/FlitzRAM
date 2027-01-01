cmake_minimum_required(VERSION 3.25)

# Original standalone common scalar block codec correctness target only.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" source_dir)
file(REAL_PATH "${source_dir}/../.." repo_root)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" binary_dir)
string(FIND "${binary_dir}/" "${repo_root}/" inside_repo)
if(CMAKE_HOST_WIN32)
  # Fold only this lexical comparison; it is not physical-path authority.
  string(TOLOWER "${binary_dir}/" windows_binary)
  string(TOLOWER "${repo_root}/" windows_repo)
  string(TOLOWER "${source_dir}/" windows_source)
  string(FIND "${windows_binary}" "${windows_repo}" windows_inside_repo)
  string(FIND "${windows_binary}" "${windows_source}" windows_inside_source)
  if(windows_inside_repo EQUAL 0 OR windows_inside_source EQUAL 0)
    message(FATAL_ERROR "Windows lexical source/repository alias refused.")
  endif()
  message(FATAL_ERROR
    "Windows correctness HOLD before project: "
    "separately qualified physical launcher required."
  )
endif()
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL source_dir
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL binary_dir
   OR inside_repo EQUAL 0)
  message(FATAL_ERROR
    "Select this standalone source and a fresh canonical external build."
  )
endif()

option(FLITZ_RAM_ENABLE_COMMON_CPU_BLOCK_CODEC_V1_DEV
    "Admit separate original common CPU block codec V1 correctness only" OFF)
if(NOT FLITZ_RAM_ENABLE_COMMON_CPU_BLOCK_CODEC_V1_DEV)
  message(FATAL_ERROR
    "Explicit standalone opt-in required; not a product mode."
  )
endif()
option(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV
    "Select separate prospective x64 MSVC correctness profile" OFF)
option(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS
    "Select separate GNU ASan/UBSan controls" OFF)
option(FLITZ_RAM_ENABLE_COMMON_CPU_BLOCK_FAST_NOMATCH_DEV
    "Admit separate explicit V1 no-match correctness controls" OFF)
option(FLITZ_RAM_ENABLE_COMMON_CPU_PAID_RECORD_LANE_DEV
    "Admit separate original paid record-lane correctness controls" OFF)
if(FLITZ_RAM_ENABLE_COMMON_CPU_PAID_RECORD_LANE_DEV)
  string(FIND "${repo_root}/" "${binary_dir}/" record_lane_repo_in_binary)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV
      OR binary_dir STREQUAL "/" OR record_lane_repo_in_binary EQUAL 0)
    message(FATAL_ERROR
      "Paid record-lane controls require a disjoint GNU build route.")
  endif()
endif()
option(FLITZ_RAM_ENABLE_PRIVATE_V1_BLOCK_STORE_DEV
    "Admit separate private-app indexed common V1 block store correctness" OFF)
option(FLITZ_RAM_ENABLE_PRIVATE_V1_INTERNAL_WORKSPACE_DEV
    "Admit separate internal volatile V1 workspace correctness" OFF)
if(FLITZ_RAM_ENABLE_PRIVATE_V1_INTERNAL_WORKSPACE_DEV
   AND NOT FLITZ_RAM_ENABLE_PRIVATE_V1_BLOCK_STORE_DEV)
  message(FATAL_ERROR
    "Internal workspace requires the explicit private V1 indexed store.")
endif()
option(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_WORKSPACE_DEV
    "Admit separate advisory private V1 pressure workspace controls" OFF)
if(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_WORKSPACE_DEV
   AND NOT FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_STORE_DEV)
  message(FATAL_ERROR
    "Pressure workspace requires the explicit private V1 pressure store.")
endif()
option(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_WORKER_DEV
    "Admit separate advisory private V1 pressure worker controls" OFF)
if(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_WORKER_DEV
   AND NOT FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_WORKSPACE_DEV)
  message(FATAL_ERROR
    "Pressure worker requires explicit pressure workspace controls.")
endif()
option(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_GUI_BRIDGE_DEV
    "Admit separate portable pressure workspace GUI bridge controls" OFF)
if(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_GUI_BRIDGE_DEV
   AND NOT FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_WORKER_DEV)
  message(FATAL_ERROR
    "GUI bridge requires explicit pressure worker controls.")
endif()
option(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_DEV
    "Admit separate retained fake transport correctness controls" OFF)
if(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_DEV
   AND (NOT FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_GUI_BRIDGE_DEV
        OR FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV))
  message(FATAL_ERROR
    "Fake transport requires explicit GNU portable GUI bridge controls.")
endif()
option(FLITZ_RAM_ENABLE_PRIVATE_V1_GUI_NATIVE_SHAPED_DEV
    "Admit separate native-shaped invented API correctness controls" OFF)
if(FLITZ_RAM_ENABLE_PRIVATE_V1_GUI_NATIVE_SHAPED_DEV
   AND (NOT FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_DEV
        OR FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV))
  message(FATAL_ERROR
    "Native-shaped controls require explicit GNU fake transport controls.")
endif()
option(FLITZ_RAM_ENABLE_PRIVATE_V1_SNAPSHOT_DEV
    "Admit separate private-app V1 sparse snapshot manifest correctness" OFF)
if(FLITZ_RAM_ENABLE_PRIVATE_V1_SNAPSHOT_DEV
  AND NOT FLITZ_RAM_ENABLE_PRIVATE_V1_BLOCK_STORE_DEV
)
  message(FATAL_ERROR
    "Snapshot correctness requires the "
    "explicit private indexed V1 store profile."
  )
endif()
option(FLITZ_RAM_ENABLE_PRIVATE_V1_SNAPSHOT_DELTA_DEV
    "Admit separate private-app V1 sparse snapshot delta correctness" OFF)
if(FLITZ_RAM_ENABLE_PRIVATE_V1_SNAPSHOT_DELTA_DEV
  AND NOT FLITZ_RAM_ENABLE_PRIVATE_V1_SNAPSHOT_DEV
)
  message(FATAL_ERROR
    "Delta correctness requires the explicit private V1 snapshot profile."
  )
endif()
option(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_STORE_DEV
    "Admit separate advisory private V1 pressure store correctness" OFF)
if(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_STORE_DEV
   AND NOT FLITZ_RAM_ENABLE_PRIVATE_V1_BLOCK_STORE_DEV)
  message(FATAL_ERROR
        "Pressure controls require the explicit private V1 store profile.")
endif()
option(FLITZ_RAM_ENABLE_PRIVATE_V1_BATCH_READ_DEV
    "Admit separate generation-consistent private V1 batch read controls" OFF)
if(FLITZ_RAM_ENABLE_PRIVATE_V1_BATCH_READ_DEV
   AND NOT FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_STORE_DEV)
  message(FATAL_ERROR
        "Batch read controls require the explicit private V1 pressure store.")
endif()
option(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_SNAPSHOT_DEV
    "Admit separate advisory private V1 snapshot access correctness" OFF)
if(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_SNAPSHOT_DEV
   AND (NOT FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_STORE_DEV
        OR NOT FLITZ_RAM_ENABLE_PRIVATE_V1_SNAPSHOT_DEV))
  message(FATAL_ERROR
    "Pressure snapshot access requires explicit pressure and snapshot profiles."
  )
endif()
option(FLITZ_RAM_ENABLE_WIN32_PRESSURE_SAMPLE_MODEL_DEV
    "Admit separate inert Win32 pressure sample model controls" OFF)
if(FLITZ_RAM_ENABLE_WIN32_PRESSURE_SAMPLE_MODEL_DEV
   AND NOT FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_STORE_DEV)
  message(FATAL_ERROR
    "Pressure sample model requires the explicit private V1 pressure store."
  )
endif()
option(FLITZ_RAM_ENABLE_STABLE_RADIX_GRAPH_DEV
    "Admit separate original stable radix predecessor and graph controls" OFF)
if(NOT CMAKE_GENERATOR STREQUAL "Ninja"
   OR NOT "${CMAKE_GENERATOR_PLATFORM}" STREQUAL ""
   OR NOT "${CMAKE_GENERATOR_TOOLSET}" STREQUAL ""
   OR NOT IS_ABSOLUTE "${CMAKE_CXX_COMPILER}"
   OR NOT IS_ABSOLUTE "${CMAKE_MAKE_PROGRAM}"
   OR NOT IS_ABSOLUTE "${CMAKE_LINKER}"
   OR NOT IS_ABSOLUTE "${CMAKE_AR}")
  message(FATAL_ERROR
    "Use the separately admitted exact compiler, "
    "Ninja and archive/link route; no discovery."
  )
endif()
if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
  if(NOT CMAKE_HOST_WIN32 OR FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS
    OR NOT IS_ABSOLUTE "${CMAKE_RC_COMPILER}" OR NOT IS_ABSOLUTE "${CMAKE_MT}"
  )
    message(FATAL_ERROR
      "Separate x64 Windows MSVC correctness only, "
      "no sanitizer or fallback profile."
    )
  endif()
  cmake_policy(SET CMP0091 NEW)
  if(DEFINED CMAKE_MSVC_RUNTIME_LIBRARY
       AND NOT CMAKE_MSVC_RUNTIME_LIBRARY STREQUAL "MultiThreadedDLL")
    message(FATAL_ERROR
      "The private MSVC correctness route requires "
      "the selected dynamic release runtime."
    )
  endif()
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreadedDLL")
else()
  if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux"
       OR NOT IS_ABSOLUTE "${CMAKE_RANLIB}")
    message(FATAL_ERROR
      "Separate x64 GNU correctness and exact archive-index route only."
    )
  endif()
endif()

project(FlitzRamCommonCpuBlockCodecV1Dev LANGUAGES CXX)
if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES
  "^(x86_64|AMD64)$"
  OR CMAKE_CROSSCOMPILING OR CMAKE_CONFIGURATION_TYPES OR NOT CMAKE_BUILD_TYPE
  STREQUAL ""
   OR NOT CMAKE_CXX_FLAGS STREQUAL "" OR NOT CMAKE_EXE_LINKER_FLAGS STREQUAL ""
   OR CMAKE_INTERPROCEDURAL_OPTIMIZATION)
  message(FATAL_ERROR
    "Exact x64 single-configuration profile; no default flags or LTO."
  )
endif()
if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Windows" OR NOT CMAKE_CXX_COMPILER_ID
    STREQUAL "MSVC"
    OR NOT CMAKE_CXX_COMPILER_VERSION VERSION_EQUAL "19.52.37032"
    OR NOT MSVC_VERSION EQUAL 1952
       OR NOT CMAKE_MSVC_RUNTIME_LIBRARY STREQUAL "MultiThreadedDLL")
    message(FATAL_ERROR
      "Prospective exact x64 MSVC correctness profile only, no fallback."
    )
  endif()
else()
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_CXX_COMPILER_ID
    STREQUAL "GNU"
       OR NOT CMAKE_CXX_COMPILER_VERSION VERSION_EQUAL "14.2.0")
    message(FATAL_ERROR
      "Select the separately qualified GNU 14.2.0 direct correctness profile."
    )
  endif()
endif()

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
      "Original source role changed; requalification required."
    )
  endif()
endfunction()

require_exact_role("research/common_cpu_block/block_codec_v1.cpp" 27906
    "c8a5ae8e77ea326d8fbf3b2270e1ca9cc3a4f4473634a8f5633ed457424e088f")
require_exact_role("research/common_cpu_block/block_codec_v1.hpp" 3194
    "4f141e3f81a536f1ab9c6c5969e69758e8d1ac2bc55883c8608578b6fd771dbe")
require_exact_role("research/common_cpu_block/block_codec_v1_fast_nomatch.hpp"
  837
    "0426453b861402b385ca0fb3972e9e6c2b84d29890923a495c37c0a7bd51bdee")
require_exact_role(
  "research/common_cpu_block/block_codec_v1_fast_nomatch_tests.cpp" 9711
    "51bafa22e88261988090e46e838ed2fa44fbdea7ac5277ec054403bf8266434f")
require_exact_role(
  "research/common_cpu_block/block_codec_v1_public_consumer.cpp" 570
    "35404f3d3cb29b8d8694aa489be1e490aaed1e21598e5329595d66297fc838eb")
require_exact_role("research/common_cpu_block/block_codec_v1_test_fixtures.hpp"
  15165
    "99abf6fdc1768725b5cd49017d6c0ef749005f9ba51cd3c25e7a498269db0f25")
require_exact_role("research/common_cpu_block/block_codec_v1_tests.cpp" 32281
    "0b26bc7d5dc900a13fa2846918cf20705dbd46750f660ef527c9b1b0b45b4138")
require_exact_role("research/common_cpu_block/block_codec_v1_wire.hpp" 9047
    "870c1c8ffda16a3132810133a09bc1bbe2fe3ea167637c98a5805dd4be3aa908")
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
require_exact_role("research/decimal_lane/context_rank/context_rank_frame.hpp"
  11003
    "60b9be936defadd2d1d7ee661ea2566c2d5a98881ca7d74c39fc14fe4badc18d")
require_exact_role(
  "research/decimal_lane/context_rank/context_rank_frame_oracle.hpp" 11312
    "11a83e720194730cdadcb663fbaab2a4d1a0126ffaab94787c63077f49e80575")
require_exact_role("research/decimal_lane/context_rank/context_rank_oracle.hpp"
  12302
    "a73e03dd90074ee96255c77852af45619d378ea64d17ec934ac9e1a99ab9d1c3")
require_exact_role(
  "research/decimal_lane/context_rank/context_rank_reference.hpp" 15402
    "b12de86c4eaccb9c9565152076715a7a15ab3f2e31d926319eba2366404ad5a2")
require_exact_role("research/decimal_lane/context_rank/cr_jl_oracle.hpp" 16867
    "f8c4de6038ecd04def57cae534dd03bf226981d128b78ba7fbd39062a7890627")
require_exact_role("research/decimal_lane/context_rank/cr_jl_reference.hpp"
  16576
    "0a02a766ab47697089be0a8257287a8171c74a096cd7a6af5646e80bc815e6b2")
require_exact_role("research/decimal_lane/context_rank/cr_jl_types.hpp" 1579
    "2dd255743f43df0829cea98c5f6f7d8a72c53c4537b5059cd71f4072c3cd1c65")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_literal_frame.hpp" 18753
    "150b662c71824f8af544997ab4b92112c220cb6f37c96ccecbc589609bc3d4d5")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_literal_frame_oracle.hpp" 19065
    "1906b22e3c34689169e1af19bae66f89792ca60594aa744efbcc41844eadffc0")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_frame.hpp" 16072
    "975b2d7e8d346ccd777a895a7ca09af1737a14b7f68871af45c23b3d8fb641eb")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_frame_oracle.hpp" 15647
    "120e1a5268f1e3e64d852db0bc355f41ffd8a6e8c8b90819bc32fbc0d5bc0b7e")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_oracle.hpp" 18893
    "c1838a4b1eb2a56ae37c7802cd6410f4c0c346be40aaa8a9534558f3c01e308a")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_reference.hpp" 18339
    "cf3a81814f4e09a87a4280496140b16541ecb1bdb034b8a36e050fb2ddf45423")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_frame.hpp" 11826
    "85afb195a08e614ca8ddc85006812766903dfbaf899404fa783b71e49fee26ec")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_frame_oracle.hpp" 11509
    "10352a4984b359c54a795e29a96dc165e082831e8b15e9854592fcf334469480")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_oracle.hpp" 17566
    "7344c479f733d233decfe773fca762060b9bacb741f296e6c61cbee0d94bbc5e")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_reference.hpp" 17894
    "45b95d0d02a15a779cf4e6d2a8dd38b846a0aafc6d07d5b127fd3fde71474e09")
require_exact_role("research/decimal_lane/context_rank/cr_joint_tail_frame.hpp"
  18646
    "fa8e60e1313a32b5970ae3d57400d16f0917765a618e73f838962af657504eeb")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_tail_frame_oracle.hpp" 17087
    "c06db97dcbfdaf3d1bdfbba8be804112e042c190ee6ff06e150ccc27dd5733ab")
require_exact_role("research/decimal_lane/context_rank/cr_jt_oracle.hpp" 13366
    "36993df8a686b4aea41e0b28083de69997fe33bc1871a21825acd5937b8c7575")
require_exact_role("research/decimal_lane/context_rank/cr_jt_reference.hpp"
  14102
    "64a8bf7bdb47c9cd4c6726b72aa2fb0e967b275242d5234b7a0e1676db40be45")
require_exact_role("research/decimal_lane/context_rank/cr_jt_types.hpp" 2258
    "0ba6b7b001d4ff8b79fe9fdb742ff551c9761a977a12d5285eaea7d72e3bdff9")
require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp"
  22230
    "cf21ef973b481e3ff59ebf24a4a97cfc4a92f23048836ea511fb22c6e8df673b")
require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp" 4031
    "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d")
require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_wire_primitives.hpp" 2199
    "9e2cb1dde3919306bb7dedcd53ff7d7bc8517b92964607aead5f2224a94e77e9")

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
# Apply the selected strict C++20 development compile profile.
function(block_compile_profile name)
  target_compile_features(${name} PRIVATE cxx_std_20)
  set_target_properties(${name} PROPERTIES CXX_EXTENSIONS OFF
    INTERPROCEDURAL_OPTIMIZATION FALSE
  )
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
    set_target_properties(${name} PROPERTIES MSVC_RUNTIME_LIBRARY
      MultiThreadedDLL
    )
    target_compile_options(${name} PRIVATE /W4 /WX /permissive- /Zc:__cplusplus
            /Zc:preprocessor /EHsc /utf-8 /O2 /GL- /nologo
            /sourceDependencies "${binary_dir}/${name}.deps.json")
  else()
    target_compile_options(${name} PRIVATE -Wall -Wextra -Wpedantic -Wconversion
            -Wsign-conversion -Wshadow -Werror -fno-lto)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      target_compile_options(${name} PRIVATE -O1 -g -fsanitize=address,undefined
                -fno-omit-frame-pointer -fno-sanitize-recover=all -fno-pie)
    else()
      target_compile_options(${name} PRIVATE -O2)
    endif()
  endif()
endfunction()

# Enable the clean phrase profile and private include roots.
function(block_private_profile name)
  target_compile_definitions(${name} PRIVATE FLITZ_RAM_CLEAN_PHRASE_PROFILE=1)
  target_include_directories(${name} PRIVATE
        "${repo_root}"
        "${repo_root}/research/decimal_lane/context_rank"
        "${repo_root}/research/decimal_lane/adaptive_context"
        "${repo_root}/research/decimal_lane/distance_class"
        "${repo_root}/research/private_app_cpu/owned_clean_phrase")
endfunction()

add_library(flitz_ram_common_cpu_block_v1 STATIC block_codec_v1.cpp)
target_include_directories(flitz_ram_common_cpu_block_v1 PUBLIC "${source_dir}")
block_compile_profile(flitz_ram_common_cpu_block_v1)
block_private_profile(flitz_ram_common_cpu_block_v1)
set_target_properties(flitz_ram_common_cpu_block_v1 PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}"
)

# Separate consumer object has only the
# public header and no private profile macro.
add_library(flitz_ram_common_cpu_block_v1_public_consumer OBJECT
  block_codec_v1_public_consumer.cpp
)
target_include_directories(flitz_ram_common_cpu_block_v1_public_consumer PRIVATE
  "${source_dir}"
)
block_compile_profile(flitz_ram_common_cpu_block_v1_public_consumer)

add_executable(flitz_ram_common_cpu_block_v1_controls block_codec_v1_tests.cpp
    $<TARGET_OBJECTS:flitz_ram_common_cpu_block_v1_public_consumer>)
target_link_libraries(flitz_ram_common_cpu_block_v1_controls PRIVATE
  flitz_ram_common_cpu_block_v1
)
block_compile_profile(flitz_ram_common_cpu_block_v1_controls)
block_private_profile(flitz_ram_common_cpu_block_v1_controls)
set_target_properties(flitz_ram_common_cpu_block_v1_controls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${binary_dir}"
)
if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
  target_link_options(flitz_ram_common_cpu_block_v1_controls PRIVATE /WX
    /INCREMENTAL:NO /MACHINE:X64
        /NXCOMPAT /DYNAMICBASE /HIGHENTROPYVA)
else()
  target_link_options(flitz_ram_common_cpu_block_v1_controls PRIVATE -fno-lto)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
    target_link_options(flitz_ram_common_cpu_block_v1_controls PRIVATE
      -fsanitize=address,undefined
            -fno-sanitize-recover=all -no-pie)
  endif()
endif()
enable_testing()
add_test(NAME flitz_ram_common_cpu_block_v1_correctness COMMAND
  "$<TARGET_FILE:flitz_ram_common_cpu_block_v1_controls>"
)
set_tests_properties(flitz_ram_common_cpu_block_v1_correctness PROPERTIES
    WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)
if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
  set_tests_properties(flitz_ram_common_cpu_block_v1_correctness PROPERTIES
    ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0"
  )
endif()
# Explicit additional correctness only; never selected by the ordinary V1 API.
if(FLITZ_RAM_ENABLE_COMMON_CPU_BLOCK_FAST_NOMATCH_DEV)
  add_executable(flitz_ram_common_cpu_block_v1_fast_nomatch_controls
        block_codec_v1_fast_nomatch_tests.cpp)
  target_link_libraries(flitz_ram_common_cpu_block_v1_fast_nomatch_controls
    PRIVATE
        flitz_ram_common_cpu_block_v1)
  block_compile_profile(flitz_ram_common_cpu_block_v1_fast_nomatch_controls)
  block_private_profile(flitz_ram_common_cpu_block_v1_fast_nomatch_controls)
  set_target_properties(flitz_ram_common_cpu_block_v1_fast_nomatch_controls
    PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
    target_link_options(flitz_ram_common_cpu_block_v1_fast_nomatch_controls
      PRIVATE
      /WX /INCREMENTAL:NO /MACHINE:X64 /NXCOMPAT /DYNAMICBASE /HIGHENTROPYVA
    )
  else()
    target_link_options(flitz_ram_common_cpu_block_v1_fast_nomatch_controls
      PRIVATE -fno-lto
    )
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      target_link_options(flitz_ram_common_cpu_block_v1_fast_nomatch_controls
        PRIVATE
                -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie)
    endif()
  endif()
  add_test(NAME flitz_ram_common_cpu_block_v1_fast_nomatch_correctness
    COMMAND "$<TARGET_FILE:flitz_ram_common_cpu_block_v1_fast_nomatch_controls>"
  )
  set_tests_properties(flitz_ram_common_cpu_block_v1_fast_nomatch_correctness
    PROPERTIES
        WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
    set_tests_properties(flitz_ram_common_cpu_block_v1_fast_nomatch_correctness
      PROPERTIES
            ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0")
  endif()
endif()
# Separate explicit original private-app volatile indexed store;
# no device or product route.
if(FLITZ_RAM_ENABLE_PRIVATE_V1_BLOCK_STORE_DEV)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
    message(FATAL_ERROR
      "Private indexed V1 store controls require "
      "separately observed GNU correctness."
    )
  endif()
  require_exact_role(
    "research/private_app_cpu/common_block_store/block_store_v1.hpp" 7071
        "dfbd1eb7ea3f054351a4a3dafd7952d94d96c85fd6accfa8d30bb8a66dc3cf0d")
  require_exact_role(
    "research/private_app_cpu/common_block_store/block_store_v1.cpp" 26405
        "cbd3413402d8455a046ad777798c077274b97dcec3837be405ee25411735a85e")
  require_exact_role(
    "research/private_app_cpu/common_block_store/block_store_v1_test_probe.hpp"
    752
        "106770c15115a0ce281aa5caa25b9ad6e1f6c776045972a2120eb734cbe7a690")
  require_exact_role(
    "research/private_app_cpu/common_block_store/block_store_v1_tests.cpp" 25595
        "0853bb0d90b57f1522fe3ba193f4af780c615986e58cb5543b5bf8072f330ed7")
  set(STORE_DIR "${repo_root}/research/private_app_cpu/common_block_store")
  add_library(flitz_ram_private_v1_store_normal STATIC
    "${STORE_DIR}/block_store_v1.cpp"
  )
  add_library(flitz_ram_private_v1_store_probe STATIC
    "${STORE_DIR}/block_store_v1.cpp"
  )
  target_link_libraries(flitz_ram_private_v1_store_normal PRIVATE
    flitz_ram_common_cpu_block_v1
  )
  target_link_libraries(flitz_ram_private_v1_store_probe PRIVATE
    flitz_ram_common_cpu_block_v1
  )
  target_compile_definitions(flitz_ram_private_v1_store_probe PRIVATE
    FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1
  )
  add_executable(flitz_ram_private_v1_store_normal_controls
    "${STORE_DIR}/block_store_v1_tests.cpp"
  )
  add_executable(flitz_ram_private_v1_store_probe_controls
    "${STORE_DIR}/block_store_v1_tests.cpp"
  )
  target_link_libraries(flitz_ram_private_v1_store_normal_controls PRIVATE
    flitz_ram_private_v1_store_normal flitz_ram_common_cpu_block_v1
  )
  target_link_libraries(flitz_ram_private_v1_store_probe_controls PRIVATE
    flitz_ram_private_v1_store_probe flitz_ram_common_cpu_block_v1
  )
  target_compile_definitions(flitz_ram_private_v1_store_probe_controls PRIVATE
    FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1
  )
  foreach(store_target IN ITEMS flitz_ram_private_v1_store_normal
    flitz_ram_private_v1_store_probe
  )
    block_compile_profile(${store_target})
    set_target_properties(${store_target} PROPERTIES ARCHIVE_OUTPUT_DIRECTORY
      "${binary_dir}"
    )
  endforeach()
  foreach(store_target IN ITEMS flitz_ram_private_v1_store_normal_controls
    flitz_ram_private_v1_store_probe_controls
  )
    block_compile_profile(${store_target})
    set_target_properties(${store_target} PROPERTIES RUNTIME_OUTPUT_DIRECTORY
      "${binary_dir}"
    )
    target_link_options(${store_target} PRIVATE -fno-lto)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      target_link_options(${store_target} PRIVATE -fsanitize=address,undefined
                -fno-sanitize-recover=all -no-pie)
    endif()
    add_test(NAME ${store_target} COMMAND "$<TARGET_FILE:${store_target}>")
    set_tests_properties(${store_target} PROPERTIES
            WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      set_tests_properties(${store_target} PROPERTIES ENVIRONMENT
        "ASAN_OPTIONS=detect_leaks=0"
      )
    endif()
  endforeach()
endif()
# Separate exact graph/predecessor research; no V1 codec dispatch.
if(FLITZ_RAM_ENABLE_STABLE_RADIX_GRAPH_DEV)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
    message(FATAL_ERROR
            "Stable radix graph controls require qualified GNU correctness.")
  endif()
  require_exact_role(
        "research/common_cpu_block/owned_stable_radix_graph.hpp"
        5317
        "bff82b6787c815b8e097b423dcf997d304653490cca590d0f400bc5aeacfdd0a")
  require_exact_role(
        "research/common_cpu_block/owned_stable_radix_graph_tests.cpp"
        9862
        "495c10ac86e1e7af4682b59e059b722d3abeb93b8b566046c3dcf10c09e4c50f")
  require_exact_role(
        "research/common_cpu_block/owned_stable_radix_predecessor.hpp"
        8288
        "cb4f02b55e9cf9c4e6a88be9629e2634ddb11e3a2297ff1b56ae14e6b86f7677")
  require_exact_role(
        "research/common_cpu_block/owned_stable_radix_predecessor_tests.cpp"
        8361
        "67e8c1f1ae168dfee3c111b3ad1c573d3ff66cbcd146fea0ce47b3ac4dd3dc8e")
  add_executable(flitz_ram_stable_radix_predecessor_controls
        owned_stable_radix_predecessor_tests.cpp)
  add_executable(flitz_ram_stable_radix_graph_controls
        owned_stable_radix_graph_tests.cpp)
  foreach(radix_target IN ITEMS flitz_ram_stable_radix_predecessor_controls
        flitz_ram_stable_radix_graph_controls)
    block_compile_profile(${radix_target})
    target_include_directories(${radix_target} PRIVATE
            "${source_dir}"
            "${repo_root}/research/private_app_cpu/owned_clean_phrase")
    set_target_properties(${radix_target} PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
    target_link_options(${radix_target} PRIVATE -fno-lto)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      target_link_options(${radix_target} PRIVATE
                -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie)
    endif()
    add_test(NAME ${radix_target} COMMAND "$<TARGET_FILE:${radix_target}>")
    set_tests_properties(${radix_target} PROPERTIES
            WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      set_tests_properties(${radix_target} PROPERTIES
                ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0")
    endif()
  endforeach()
endif()
# Separate explicit original private-app portable sparse snapshot;
# not persistence or a device.
if(FLITZ_RAM_ENABLE_PRIVATE_V1_SNAPSHOT_DEV)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
    message(FATAL_ERROR
      "Private V1 snapshot controls require "
      "separately observed GNU correctness."
    )
  endif()
  require_exact_role(
    "research/private_app_cpu/common_block_store/snapshot_manifest_v1.hpp" 3687
        "80672170a3daf5da486986b90e46c3449b8c7c00001253c5df4132cf1c7e4a52")
  require_exact_role(
    "research/private_app_cpu/common_block_store/snapshot_manifest_v1.cpp" 20050
        "7557f0531bfa6c914f107391e8eb4a4f152bd3930ba82398a368fe3a898b95a3")
  require_exact_role("research/private_app_cpu/common_block_store/snapshot_manifest_v1_test_probe.hpp" 800
        "aa827df92063b698886fe482a2e40c664341286baf4df90a8e42bd582a7f3b4d")
  require_exact_role(
    "research/private_app_cpu/common_block_store/snapshot_manifest_v1_tests.cpp"
    34514
        "02e0c184ed1aaf97656951449d52c602edcfe644a63697545fce27683e3e772a")
  add_library(flitz_ram_private_v1_snapshot_normal STATIC
    "${STORE_DIR}/snapshot_manifest_v1.cpp"
  )
  add_library(flitz_ram_private_v1_snapshot_probe STATIC
    "${STORE_DIR}/snapshot_manifest_v1.cpp"
  )
  target_link_libraries(flitz_ram_private_v1_snapshot_normal PRIVATE
        flitz_ram_private_v1_store_normal flitz_ram_common_cpu_block_v1)
  target_link_libraries(flitz_ram_private_v1_snapshot_probe PRIVATE
        flitz_ram_private_v1_store_probe flitz_ram_common_cpu_block_v1)
  target_compile_definitions(flitz_ram_private_v1_snapshot_probe PRIVATE
        FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE=1)
  add_executable(flitz_ram_private_v1_snapshot_normal_controls
        "${STORE_DIR}/snapshot_manifest_v1_tests.cpp")
  add_executable(flitz_ram_private_v1_snapshot_probe_controls
        "${STORE_DIR}/snapshot_manifest_v1_tests.cpp")
  target_link_libraries(flitz_ram_private_v1_snapshot_normal_controls PRIVATE
        flitz_ram_private_v1_snapshot_normal flitz_ram_private_v1_store_normal
        flitz_ram_common_cpu_block_v1)
  target_link_libraries(flitz_ram_private_v1_snapshot_probe_controls PRIVATE
        flitz_ram_private_v1_snapshot_probe flitz_ram_private_v1_store_probe
        flitz_ram_common_cpu_block_v1)
  target_compile_definitions(flitz_ram_private_v1_snapshot_probe_controls
    PRIVATE
    FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE=1 FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1
  )
  foreach(snapshot_target IN ITEMS flitz_ram_private_v1_snapshot_normal
        flitz_ram_private_v1_snapshot_probe)
    block_compile_profile(${snapshot_target})
    set_target_properties(${snapshot_target} PROPERTIES ARCHIVE_OUTPUT_DIRECTORY
      "${binary_dir}"
    )
  endforeach()
  foreach(snapshot_target IN ITEMS flitz_ram_private_v1_snapshot_normal_controls
        flitz_ram_private_v1_snapshot_probe_controls)
    block_compile_profile(${snapshot_target})
    set_target_properties(${snapshot_target} PROPERTIES RUNTIME_OUTPUT_DIRECTORY
      "${binary_dir}"
    )
    target_link_options(${snapshot_target} PRIVATE -fno-lto)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      target_link_options(${snapshot_target} PRIVATE
        -fsanitize=address,undefined
                -fno-sanitize-recover=all -no-pie)
    endif()
    add_test(NAME ${snapshot_target} COMMAND "$<TARGET_FILE:${snapshot_target}>"
    )
    set_tests_properties(${snapshot_target} PROPERTIES
            WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      set_tests_properties(${snapshot_target} PROPERTIES ENVIRONMENT
        "ASAN_OPTIONS=detect_leaks=0"
      )
    endif()
  endforeach()
endif()
# Separate explicit original private-app incremental snapshot delta;
# not persistence or a device.
if(FLITZ_RAM_ENABLE_PRIVATE_V1_SNAPSHOT_DELTA_DEV)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
    message(FATAL_ERROR
      "Private V1 snapshot delta controls require "
      "separately observed GNU correctness."
    )
  endif()
  require_exact_role(
    "research/private_app_cpu/common_block_store/snapshot_delta_v1.hpp" 3973
        "05b4042f87513c09256f278b0143803a6f66bdd00e5c901fbb624ea2222badd5")
  require_exact_role("research/private_app_cpu/common_block_store/snapshot_delta_v1_test_probe.hpp" 615
        "bfa46670378db7238ecda5eae5de37d45a5e647433ed772f96ffd5b5327e1061")
  require_exact_role(
    "research/private_app_cpu/common_block_store/snapshot_delta_v1.cpp" 24476
        "b448badc35167aadb137a61651f94a13f10d606169f6c6b43b8b5e8908114e00")
  require_exact_role(
    "research/private_app_cpu/common_block_store/snapshot_delta_v1_tests.cpp"
    53169
        "11d66328197095516614919aecf4cdf39d5e09d8b927dd8c1c03e8d127cd8451")
  add_library(flitz_ram_private_v1_delta_normal STATIC
    "${STORE_DIR}/snapshot_delta_v1.cpp"
  )
  add_library(flitz_ram_private_v1_delta_probe STATIC
    "${STORE_DIR}/snapshot_delta_v1.cpp"
  )
  target_link_libraries(flitz_ram_private_v1_delta_normal PRIVATE
        flitz_ram_private_v1_snapshot_normal flitz_ram_private_v1_store_normal
        flitz_ram_common_cpu_block_v1)
  target_link_libraries(flitz_ram_private_v1_delta_probe PRIVATE
        flitz_ram_private_v1_snapshot_probe flitz_ram_private_v1_store_probe
        flitz_ram_common_cpu_block_v1)
  target_compile_definitions(flitz_ram_private_v1_delta_probe PRIVATE
        FLITZ_PRIVATE_V1_DELTA_TEST_PROBE=1)
  add_executable(flitz_ram_private_v1_delta_normal_controls
        "${STORE_DIR}/snapshot_delta_v1_tests.cpp")
  add_executable(flitz_ram_private_v1_delta_probe_controls
        "${STORE_DIR}/snapshot_delta_v1_tests.cpp")
  target_link_libraries(flitz_ram_private_v1_delta_normal_controls PRIVATE
        flitz_ram_private_v1_delta_normal flitz_ram_private_v1_snapshot_normal
        flitz_ram_private_v1_store_normal flitz_ram_common_cpu_block_v1)
  target_link_libraries(flitz_ram_private_v1_delta_probe_controls PRIVATE
        flitz_ram_private_v1_delta_probe flitz_ram_private_v1_snapshot_probe
        flitz_ram_private_v1_store_probe flitz_ram_common_cpu_block_v1)
  target_compile_definitions(flitz_ram_private_v1_delta_probe_controls PRIVATE
    FLITZ_PRIVATE_V1_DELTA_TEST_PROBE=1 FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE=1
  )
  foreach(delta_target IN ITEMS flitz_ram_private_v1_delta_normal
        flitz_ram_private_v1_delta_probe)
    block_compile_profile(${delta_target})
    set_target_properties(${delta_target} PROPERTIES ARCHIVE_OUTPUT_DIRECTORY
      "${binary_dir}"
    )
  endforeach()
  foreach(delta_target IN ITEMS flitz_ram_private_v1_delta_normal_controls
        flitz_ram_private_v1_delta_probe_controls)
    block_compile_profile(${delta_target})
    set_target_properties(${delta_target} PROPERTIES RUNTIME_OUTPUT_DIRECTORY
      "${binary_dir}"
    )
    target_link_options(${delta_target} PRIVATE -fno-lto)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      target_link_options(${delta_target} PRIVATE -fsanitize=address,undefined
                -fno-sanitize-recover=all -no-pie)
    endif()
    add_test(NAME ${delta_target} COMMAND "$<TARGET_FILE:${delta_target}>")
    set_tests_properties(${delta_target} PROPERTIES
            WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      set_tests_properties(${delta_target} PROPERTIES ENVIRONMENT
        "ASAN_OPTIONS=detect_leaks=0"
      )
    endif()
  endforeach()
endif()
# Separate explicit advisory private-app pressure owner; no OS provider.
if(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_STORE_DEV)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
    message(FATAL_ERROR
            "Private V1 pressure controls require qualified GNU correctness.")
  endif()
  set(PRESSURE_REL "research/private_app_cpu/common_block_store")
  require_exact_role(
        "${PRESSURE_REL}/pressure_store_v1.hpp"
        9070
        "c59026b72f788123516a7b55d766465bf1a297935a359f856a21e5f37427b55f")
  require_exact_role(
        "${PRESSURE_REL}/pressure_store_v1.cpp"
        27728
        "70150a09ef77a769db65eb1d00b7c3ab15ab4e9cf79cce9a0362bbb751ba2ec7")
  require_exact_role(
        "${PRESSURE_REL}/pressure_store_v1_tests.cpp"
        41412
        "0c5e329312a3e193e35de49f700a35eddd65114027e261e062c67b57f1de7179")
  add_library(flitz_ram_private_v1_pressure_normal STATIC
        "${STORE_DIR}/pressure_store_v1.cpp")
  add_library(flitz_ram_private_v1_pressure_probe STATIC
        "${STORE_DIR}/pressure_store_v1.cpp")
  target_link_libraries(flitz_ram_private_v1_pressure_normal PRIVATE
        flitz_ram_private_v1_store_normal flitz_ram_common_cpu_block_v1)
  target_link_libraries(flitz_ram_private_v1_pressure_probe PRIVATE
        flitz_ram_private_v1_store_probe flitz_ram_common_cpu_block_v1)
  add_executable(flitz_ram_private_v1_pressure_normal_controls
        "${STORE_DIR}/pressure_store_v1_tests.cpp")
  add_executable(flitz_ram_private_v1_pressure_probe_controls
        "${STORE_DIR}/pressure_store_v1_tests.cpp")
  target_link_libraries(flitz_ram_private_v1_pressure_normal_controls PRIVATE
        flitz_ram_private_v1_pressure_normal flitz_ram_private_v1_store_normal
        flitz_ram_common_cpu_block_v1)
  target_link_libraries(flitz_ram_private_v1_pressure_probe_controls PRIVATE
        flitz_ram_private_v1_pressure_probe flitz_ram_private_v1_store_probe
        flitz_ram_common_cpu_block_v1)
  target_compile_definitions(flitz_ram_private_v1_pressure_probe_controls
        PRIVATE FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1)
  foreach(pressure_target IN ITEMS flitz_ram_private_v1_pressure_normal
        flitz_ram_private_v1_pressure_probe)
    block_compile_profile(${pressure_target})
    set_target_properties(${pressure_target} PROPERTIES
            ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")
  endforeach()
  foreach(pressure_target IN ITEMS
        flitz_ram_private_v1_pressure_normal_controls
        flitz_ram_private_v1_pressure_probe_controls)
    block_compile_profile(${pressure_target})
    set_target_properties(${pressure_target} PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
    target_link_options(${pressure_target} PRIVATE -fno-lto)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      target_link_options(${pressure_target} PRIVATE
                -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie)
    endif()
    add_test(NAME ${pressure_target}
            COMMAND "$<TARGET_FILE:${pressure_target}>")
    set_tests_properties(${pressure_target} PROPERTIES
            WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      set_tests_properties(${pressure_target} PROPERTIES
                ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0")
    endif()
  endforeach()
endif()
# Separate explicit advisory private-app snapshot access; no OS provider.
if(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_SNAPSHOT_DEV)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
    message(FATAL_ERROR
            "Pressure snapshot access requires qualified GNU correctness.")
  endif()
  require_exact_role(
        "${PRESSURE_REL}/pressure_snapshot_access_v1.hpp"
        3971
        "2eab82a7f71b4817535cd8d7c9af52523c1bfa762d43b1b50b53e4928f00b291")
  require_exact_role(
        "${PRESSURE_REL}/pressure_snapshot_access_v1.cpp"
        15360
        "c61ddefc8e6a298f94055176f76c397eb4874b1b87dcc9a926a036a8cad0fe6f")
  require_exact_role(
        "${PRESSURE_REL}/pressure_snapshot_access_v1_test_probe.hpp"
        729
        "0747e6787c42ff736aa97acbecd3b8542df75f019136e13f22c71a1131b6fbc0")
  require_exact_role(
        "${PRESSURE_REL}/pressure_snapshot_access_v1_tests.cpp"
        101691
        "8b879de1db1546617edc0e4d49f74bf8c6160ea306f0fdcb9b9a56eaf2def8b7")
  add_library(flitz_ram_private_v1_pressure_snapshot_normal STATIC
        "${STORE_DIR}/pressure_snapshot_access_v1.cpp")
  target_link_libraries(flitz_ram_private_v1_pressure_snapshot_normal PRIVATE
    flitz_ram_private_v1_pressure_normal flitz_ram_private_v1_snapshot_normal
        flitz_ram_private_v1_store_normal flitz_ram_common_cpu_block_v1)
  add_executable(flitz_ram_private_v1_pressure_snapshot_normal_controls
        "${STORE_DIR}/pressure_snapshot_access_v1_tests.cpp")
  target_link_libraries(flitz_ram_private_v1_pressure_snapshot_normal_controls
    PRIVATE
        flitz_ram_private_v1_pressure_snapshot_normal
    flitz_ram_private_v1_pressure_normal flitz_ram_private_v1_snapshot_normal
        flitz_ram_private_v1_store_normal flitz_ram_common_cpu_block_v1)
  add_library(flitz_ram_private_v1_pressure_snapshot_probe STATIC
        "${STORE_DIR}/pressure_snapshot_access_v1.cpp")
  target_link_libraries(flitz_ram_private_v1_pressure_snapshot_probe PRIVATE
        flitz_ram_private_v1_pressure_probe flitz_ram_private_v1_snapshot_probe
        flitz_ram_private_v1_store_probe flitz_ram_common_cpu_block_v1)
  add_executable(flitz_ram_private_v1_pressure_snapshot_probe_controls
        "${STORE_DIR}/pressure_snapshot_access_v1_tests.cpp")
  target_link_libraries(flitz_ram_private_v1_pressure_snapshot_probe_controls
    PRIVATE
        flitz_ram_private_v1_pressure_snapshot_probe
        flitz_ram_private_v1_pressure_probe flitz_ram_private_v1_snapshot_probe
        flitz_ram_private_v1_store_probe flitz_ram_common_cpu_block_v1)
  target_compile_definitions(flitz_ram_private_v1_pressure_snapshot_probe
        PRIVATE FLITZ_PRIVATE_V1_PRESSURE_SNAPSHOT_TEST_PROBE=1)
  target_compile_definitions(
    flitz_ram_private_v1_pressure_snapshot_probe_controls
        PRIVATE FLITZ_PRIVATE_V1_PRESSURE_SNAPSHOT_TEST_PROBE=1
    FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE=1 FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1
  )
  foreach(snapshot_access_target IN ITEMS
    flitz_ram_private_v1_pressure_snapshot_normal
        flitz_ram_private_v1_pressure_snapshot_probe)
    block_compile_profile(${snapshot_access_target})
    set_target_properties(${snapshot_access_target} PROPERTIES
            ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")
  endforeach()
  foreach(snapshot_access_target IN ITEMS
        flitz_ram_private_v1_pressure_snapshot_normal_controls
        flitz_ram_private_v1_pressure_snapshot_probe_controls)
    block_compile_profile(${snapshot_access_target})
    set_target_properties(${snapshot_access_target} PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
    target_link_options(${snapshot_access_target} PRIVATE -fno-lto)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      target_link_options(${snapshot_access_target} PRIVATE
                -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie)
    endif()
    add_test(NAME ${snapshot_access_target}
            COMMAND "$<TARGET_FILE:${snapshot_access_target}>")
    set_tests_properties(${snapshot_access_target} PROPERTIES
            WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      set_tests_properties(${snapshot_access_target} PROPERTIES
                ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0")
    endif()
  endforeach()
endif()
# Separate original private-app batch logical read controls; no OS provider.
if(FLITZ_RAM_ENABLE_PRIVATE_V1_BATCH_READ_DEV)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
    message(FATAL_ERROR "Batch read requires qualified GNU correctness.")
  endif()
  require_exact_role(
        "${PRESSURE_REL}/batch_read_v1_test_probe.hpp"
        1015
        "2d1cad942e9707634b863080a6544a277d9d70d79b6aabbd816cb55c0be03d5d")
  require_exact_role(
        "${PRESSURE_REL}/batch_read_v1_tests.cpp"
        141303
        "25b2e5823379b82ae96f4922b110b9e9d885231942fa2a8cb29caf7c09a60b88")
  add_library(flitz_ram_private_v1_batch_store_probe STATIC
        "${STORE_DIR}/block_store_v1.cpp")
  target_link_libraries(flitz_ram_private_v1_batch_store_probe PRIVATE
        flitz_ram_common_cpu_block_v1)
  target_compile_definitions(flitz_ram_private_v1_batch_store_probe PRIVATE
        FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1
        FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE=1)
  add_library(flitz_ram_private_v1_batch_pressure_probe STATIC
        "${STORE_DIR}/pressure_store_v1.cpp")
  target_link_libraries(flitz_ram_private_v1_batch_pressure_probe PRIVATE
        flitz_ram_private_v1_batch_store_probe flitz_ram_common_cpu_block_v1)
  target_compile_definitions(flitz_ram_private_v1_batch_pressure_probe
        PRIVATE FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1
        FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE=1)
  add_executable(flitz_ram_private_v1_batch_read_normal_controls
        "${STORE_DIR}/batch_read_v1_tests.cpp")
  target_link_libraries(flitz_ram_private_v1_batch_read_normal_controls
        PRIVATE flitz_ram_private_v1_pressure_normal
        flitz_ram_private_v1_store_normal flitz_ram_common_cpu_block_v1)
  add_executable(flitz_ram_private_v1_batch_read_probe_controls
        "${STORE_DIR}/batch_read_v1_tests.cpp")
  target_link_libraries(flitz_ram_private_v1_batch_read_probe_controls
        PRIVATE flitz_ram_private_v1_batch_pressure_probe
        flitz_ram_private_v1_batch_store_probe flitz_ram_common_cpu_block_v1)
  target_compile_definitions(flitz_ram_private_v1_batch_read_probe_controls
        PRIVATE FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1
        FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE=1)
  foreach(batch_target IN ITEMS flitz_ram_private_v1_batch_store_probe
        flitz_ram_private_v1_batch_pressure_probe)
    block_compile_profile(${batch_target})
    set_target_properties(${batch_target} PROPERTIES
            ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")
  endforeach()
  foreach(batch_target IN ITEMS
        flitz_ram_private_v1_batch_read_normal_controls
        flitz_ram_private_v1_batch_read_probe_controls)
    block_compile_profile(${batch_target})
    set_target_properties(${batch_target} PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
    target_link_options(${batch_target} PRIVATE -fno-lto)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      target_link_options(${batch_target} PRIVATE
                -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie)
    endif()
    add_test(NAME ${batch_target} COMMAND "$<TARGET_FILE:${batch_target}>")
    set_tests_properties(${batch_target} PROPERTIES
            WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      set_tests_properties(${batch_target} PROPERTIES
                ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0")
    endif()
  endforeach()
endif()
# Separate explicit original inert Win32 pressure sample model; no native API.
if(FLITZ_RAM_ENABLE_WIN32_PRESSURE_SAMPLE_MODEL_DEV)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
    message(FATAL_ERROR
            "Pressure sample model requires qualified GNU correctness.")
  endif()
  require_exact_role(
        "${PRESSURE_REL}/win32_pressure_sample_model.hpp"
        8520
        "6f76a4e6d79c21f6fa4f0a8133a17874ffa299020ac1b1771969cc24eb4af038")
  require_exact_role(
        "${PRESSURE_REL}/win32_pressure_sample_model_tests.cpp"
        45412
        "9829af27ef288f15aff137b4a6666c8f34ddbebe93e653b661216d81a1abba91")
  add_executable(flitz_ram_win32_pressure_sample_model_controls
        "${STORE_DIR}/win32_pressure_sample_model_tests.cpp")
  block_compile_profile(flitz_ram_win32_pressure_sample_model_controls)
  set_target_properties(flitz_ram_win32_pressure_sample_model_controls
        PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${binary_dir}")
  target_link_options(flitz_ram_win32_pressure_sample_model_controls
        PRIVATE -fno-lto)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
    target_link_options(flitz_ram_win32_pressure_sample_model_controls
      PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
    )
  endif()
  add_test(NAME flitz_ram_win32_pressure_sample_model_controls
        COMMAND "$<TARGET_FILE:flitz_ram_win32_pressure_sample_model_controls>")
  set_tests_properties(flitz_ram_win32_pressure_sample_model_controls
        PROPERTIES WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300
        LABELS correctness)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
    set_tests_properties(flitz_ram_win32_pressure_sample_model_controls
            PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0")
  endif()
endif()
# Shared pure ASCII parser; no direct owner/CLI object in the pressure target.
if(FLITZ_RAM_ENABLE_PRIVATE_V1_INTERNAL_WORKSPACE_DEV
   OR FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_WORKSPACE_DEV)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
    message(FATAL_ERROR
      "Workspace command controls require separately observed GNU correctness.")
  endif()
  require_exact_role(
    "research/private_app_cpu/private_workspace_command_v1.hpp"
    2377
    "cd96ab006274266382400c915b935af23a96eb1cb8ac3c9c195b0bfe2ae5292f"
  )
  require_exact_role(
    "research/private_app_cpu/private_workspace_command_v1.cpp"
    5507
    "34b1244cfc3d775a71a64f1e2cdc6fdb69460369d13a315320e13dda83a2112e"
  )
  set(WORKSPACE_COMMAND_DIR "${repo_root}/research/private_app_cpu")
  add_library(flitz_ram_private_v1_workspace_command OBJECT
    "${WORKSPACE_COMMAND_DIR}/private_workspace_command_v1.cpp"
  )
  block_compile_profile(flitz_ram_private_v1_workspace_command)
endif()
# Explicit original internal volatile V1 workspace; no pressure or product UI.
if(FLITZ_RAM_ENABLE_PRIVATE_V1_INTERNAL_WORKSPACE_DEV)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_MSVC_DEV)
    message(FATAL_ERROR
      "Internal workspace requires separately observed GNU correctness.")
  endif()
  require_exact_role(
    "research/private_app_cpu/private_workspace_v1.hpp"
    2359
    "2c31e10a01efed375502eca5cbe746a8035fe20dad59f55b0c41743b48992158"
  )
  require_exact_role(
    "research/private_app_cpu/private_workspace_v1.cpp"
    12418
    "21274cb8d4a34ce9140c320f2f294188a5ecfdb754f7e6e860275a2482a7a8da"
  )
  require_exact_role(
    "research/private_app_cpu/private_workspace_v1_cli.cpp"
    4982
    "60fd08777075b60d61db6567b701a24edf9b01fb0be0b901ef8e80e21d882fec"
  )
  require_exact_role(
    "research/private_app_cpu/private_workspace_v1_tests.cpp"
    14110
    "a4529e1e16f17a78bd1a992383e29371bc81a194c1a02f01e9510877ec6cceac"
  )
  require_exact_role(
    "research/private_app_cpu/ram_private_cpu_main.cpp"
    2936
    "2d60dcfc28b68b74412649d58dcb7fbce296753f72738462539d6e156c904a7e"
  )
  require_exact_role(
    "research/adaptive_page/adaptive_page.hpp"
    12501
    "66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8"
  )
  require_exact_role(
    "research/adaptive_page/owned_adaptive_arena.hpp"
    13064
    "2851f2a9956775551936722f00d269736035df136949e99829c88cd921ab4f78"
  )
  require_exact_role(
    "research/adaptive_page/owned_adaptive_buffer.hpp"
    13051
    "5802df0fc9d52a094521f831e35ee3710d2bbee4b9406ce51106fe118ca4586b"
  )
  require_exact_role(
    "research/adaptive_page/owned_adaptive_page.hpp"
    122892
    "5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd"
  )
  require_exact_role(
    "research/private_app_cpu/ram_private_cpu_harness.hpp"
    17153
    "53114f7f90649c50028378deabbb695091b1e41a87b86e64d766751a81a12528"
  )
  set(WORKSPACE_DIR "${repo_root}/research/private_app_cpu")
  add_library(flitz_ram_private_v1_workspace_core OBJECT
    "${WORKSPACE_DIR}/private_workspace_v1.cpp"
  )
  add_library(flitz_ram_private_v1_workspace_main OBJECT
    "${WORKSPACE_DIR}/ram_private_cpu_main.cpp"
  )
  target_compile_definitions(flitz_ram_private_v1_workspace_main PRIVATE
    FLITZ_PRIVATE_V1_INTERNAL_WORKSPACE=1
  )
  block_compile_profile(flitz_ram_private_v1_workspace_core)
  block_compile_profile(flitz_ram_private_v1_workspace_main)
  add_executable(flitz_ram_private_v1_workspace_legacy_cli
    "${WORKSPACE_DIR}/ram_private_cpu_main.cpp"
  )
  add_executable(flitz_ram_private_v1_workspace_internal_cli
    "${WORKSPACE_DIR}/private_workspace_v1_cli.cpp"
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_core>
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_main>
  )
  target_link_libraries(flitz_ram_private_v1_workspace_internal_cli PRIVATE
    flitz_ram_private_v1_store_normal flitz_ram_common_cpu_block_v1
  )
  add_executable(flitz_ram_private_v1_workspace_normal_controls
    "${WORKSPACE_DIR}/private_workspace_v1_tests.cpp"
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_core>
  )
  target_link_libraries(flitz_ram_private_v1_workspace_normal_controls PRIVATE
    flitz_ram_private_v1_store_normal flitz_ram_common_cpu_block_v1
  )
  add_executable(flitz_ram_private_v1_workspace_probe_controls
    "${WORKSPACE_DIR}/private_workspace_v1_tests.cpp"
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_core>
  )
  target_link_libraries(flitz_ram_private_v1_workspace_probe_controls PRIVATE
    flitz_ram_private_v1_store_probe flitz_ram_common_cpu_block_v1
  )
  target_compile_definitions(flitz_ram_private_v1_workspace_probe_controls
    PRIVATE
    FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1
  )
  foreach(workspace_target IN ITEMS
    flitz_ram_private_v1_workspace_legacy_cli
    flitz_ram_private_v1_workspace_internal_cli
    flitz_ram_private_v1_workspace_normal_controls
    flitz_ram_private_v1_workspace_probe_controls
  )
    block_compile_profile(${workspace_target})
    set_target_properties(${workspace_target} PROPERTIES
      RUNTIME_OUTPUT_DIRECTORY "${binary_dir}"
    )
    target_link_options(${workspace_target} PRIVATE -fno-lto)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      target_link_options(${workspace_target} PRIVATE
        -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
      )
    endif()
  endforeach()
  add_test(NAME flitz_ram_private_v1_workspace_legacy_self_test
    COMMAND "$<TARGET_FILE:flitz_ram_private_v1_workspace_legacy_cli>"
      --self-test
  )
  add_test(NAME flitz_ram_private_v1_workspace_internal_self_test
    COMMAND "$<TARGET_FILE:flitz_ram_private_v1_workspace_internal_cli>"
      --self-test
  )
  add_test(NAME flitz_ram_private_v1_workspace_normal_controls
    COMMAND "$<TARGET_FILE:flitz_ram_private_v1_workspace_normal_controls>"
  )
  add_test(NAME flitz_ram_private_v1_workspace_probe_controls
    COMMAND "$<TARGET_FILE:flitz_ram_private_v1_workspace_probe_controls>"
  )
  foreach(workspace_test IN ITEMS
    flitz_ram_private_v1_workspace_legacy_self_test
    flitz_ram_private_v1_workspace_internal_self_test
    flitz_ram_private_v1_workspace_normal_controls
    flitz_ram_private_v1_workspace_probe_controls
  )
    set_tests_properties(${workspace_test} PROPERTIES
      WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness
    )
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      set_tests_properties(${workspace_test} PROPERTIES
        ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0"
      )
    endif()
  endforeach()
endif()
# Explicit advisory private V1 pressure workspace; no OS samples or UI.
if(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_WORKSPACE_DEV)
  require_exact_role(
    "research/private_app_cpu/pressure_workspace_v1.hpp"
    4802
    "f11ab032b91ab1e56e952696440743ae39fec6d2d4c82aedacf7e7842e0afad2"
  )
  require_exact_role(
    "research/private_app_cpu/pressure_workspace_v1.cpp"
    26925
    "193dad5eb32161682da4f2e91a3a4fcdff3b3544ca555deb199d56a2b027c39c"
  )
  require_exact_role(
    "research/private_app_cpu/pressure_workspace_v1_tests.cpp"
    20152
    "a79606a6f44582c0d7765d16185d92a859ddcb43d3ad74de9af6d369ca7c0dcd"
  )
  add_library(flitz_ram_private_v1_pressure_workspace_normal OBJECT
    "${WORKSPACE_COMMAND_DIR}/pressure_workspace_v1.cpp"
  )
  add_library(flitz_ram_private_v1_pressure_workspace_probe OBJECT
    "${WORKSPACE_COMMAND_DIR}/pressure_workspace_v1.cpp"
  )
  block_compile_profile(flitz_ram_private_v1_pressure_workspace_normal)
  block_compile_profile(flitz_ram_private_v1_pressure_workspace_probe)
  target_compile_definitions(flitz_ram_private_v1_pressure_workspace_probe
    PRIVATE FLITZ_PRIVATE_V1_PRESSURE_WORKSPACE_TEST_PROBE=1
  )
  add_executable(flitz_ram_private_v1_pressure_workspace_normal_controls
    "${WORKSPACE_COMMAND_DIR}/pressure_workspace_v1_tests.cpp"
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
    $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
  )
  target_link_libraries(flitz_ram_private_v1_pressure_workspace_normal_controls
    PRIVATE flitz_ram_private_v1_pressure_normal
    flitz_ram_private_v1_store_normal flitz_ram_common_cpu_block_v1
  )
  add_executable(flitz_ram_private_v1_pressure_workspace_probe_controls
    "${WORKSPACE_COMMAND_DIR}/pressure_workspace_v1_tests.cpp"
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
    $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_probe>
  )
  target_link_libraries(flitz_ram_private_v1_pressure_workspace_probe_controls
    PRIVATE flitz_ram_private_v1_pressure_probe
    flitz_ram_private_v1_store_probe flitz_ram_common_cpu_block_v1
  )
  target_compile_definitions(
    flitz_ram_private_v1_pressure_workspace_probe_controls
    PRIVATE FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1
    FLITZ_PRIVATE_V1_PRESSURE_WORKSPACE_TEST_PROBE=1
  )
  foreach(pressure_workspace_target IN ITEMS
    flitz_ram_private_v1_pressure_workspace_normal_controls
    flitz_ram_private_v1_pressure_workspace_probe_controls
  )
    block_compile_profile(${pressure_workspace_target})
    set_target_properties(${pressure_workspace_target} PROPERTIES
      RUNTIME_OUTPUT_DIRECTORY "${binary_dir}"
    )
    target_link_options(${pressure_workspace_target} PRIVATE -fno-lto)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      target_link_options(${pressure_workspace_target} PRIVATE
        -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
      )
    endif()
    add_test(NAME ${pressure_workspace_target}
      COMMAND "$<TARGET_FILE:${pressure_workspace_target}>"
    )
    set_tests_properties(${pressure_workspace_target} PROPERTIES
      WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness
    )
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      set_tests_properties(${pressure_workspace_target} PROPERTIES
        ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0"
      )
    endif()
  endforeach()
endif()
# Separate explicit pressure worker fixture; no real sampler or native target.
if(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_WORKER_DEV)
  require_exact_role(
    "research/private_app_cpu/pressure_workspace_worker_v1_detail.hpp"
    18667
    "a059c0627db0bb4019a8ae07e5e2b34ccdf34befc65143fd9268bc69359619ed"
  )
  require_exact_role(
    "research/private_app_cpu/pressure_workspace_worker_v1_tests.cpp"
    24012
    "8c24056e18b7e5329ce1ce7ecd86d340f670fcdbf8fa7a4c5fc6700f1f594d6b"
  )
  require_exact_role(
    "research/private_app_cpu/pressure_workspace_worker_v1_win32.hpp"
    2182
    "e6b106968b30f2434165e3a742a1d9c8e3f58cf0fcf395d68f942f27e83d82b3"
  )
  require_exact_role(
    "research/private_app_cpu/common_block_store/win32_pressure_session_v1.hpp"
    3812
    "8b44e104642e3956809b8520d9d9d36b66968974858ea5b58674a7c336bd7592"
  )
  add_executable(flitz_ram_private_v1_pressure_worker_controls
    "${WORKSPACE_COMMAND_DIR}/pressure_workspace_worker_v1_tests.cpp"
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
    $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
  )
  target_link_libraries(flitz_ram_private_v1_pressure_worker_controls
    PRIVATE flitz_ram_private_v1_pressure_normal
    flitz_ram_private_v1_store_normal flitz_ram_common_cpu_block_v1
  )
  block_compile_profile(flitz_ram_private_v1_pressure_worker_controls)
  set_target_properties(flitz_ram_private_v1_pressure_worker_controls PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${binary_dir}"
  )
  target_link_options(flitz_ram_private_v1_pressure_worker_controls PRIVATE
    -fno-lto
  )
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
    target_link_options(flitz_ram_private_v1_pressure_worker_controls PRIVATE
      -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
    )
  endif()
  add_test(NAME flitz_ram_private_v1_pressure_worker_controls
    COMMAND "$<TARGET_FILE:flitz_ram_private_v1_pressure_worker_controls>"
  )
  set_tests_properties(flitz_ram_private_v1_pressure_worker_controls PROPERTIES
    WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness
  )
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
    set_tests_properties(flitz_ram_private_v1_pressure_worker_controls
      PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0"
    )
  endif()
endif()
# Separate explicit GUI intent/model and mailbox fixtures; no real UI or OS.
if(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_GUI_BRIDGE_DEV)
  require_exact_role(
    "research/private_app_cpu/pressure_workspace_gui_mailbox_v1_tests.cpp"
    28480
    "c1eac874fb93d02e1056d546b5022ec8eb76a7e2d70c998e85af84da7990e383"
  )
  require_exact_role(
    "research/private_app_cpu/pressure_workspace_gui_mailbox_v1.hpp"
    15371
    "20ca34a2bdd694a3d3939a364b58c028bf44c45b40246ad84c520263604eb0bb"
  )
  require_exact_role(
    "research/private_app_cpu/pressure_workspace_gui_model_v1_tests.cpp"
    70591
    "024b6758ebcbe010dfc413b10d3700f1cbeca746f21ceec655def41ace3cf7ca"
  )
  require_exact_role(
    "research/private_app_cpu/pressure_workspace_gui_model_v1.hpp"
    15132
    "0d824439c83cf35353086321250eee947d9928acdbfd08a2f5f442044bc3a2d2"
  )
  add_executable(flitz_ram_private_v1_gui_model_normal_controls
    "${WORKSPACE_COMMAND_DIR}/pressure_workspace_gui_model_v1_tests.cpp"
  )
  add_executable(flitz_ram_private_v1_gui_model_probe_controls
    "${WORKSPACE_COMMAND_DIR}/pressure_workspace_gui_model_v1_tests.cpp"
  )
  target_compile_definitions(flitz_ram_private_v1_gui_model_probe_controls
    PRIVATE FLITZ_PRIVATE_V1_PRESSURE_GUI_MODEL_TEST_PROBE
  )
  add_executable(flitz_ram_private_v1_gui_mailbox_normal_controls
    "${WORKSPACE_COMMAND_DIR}/pressure_workspace_gui_mailbox_v1_tests.cpp"
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
    $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
  )
  add_executable(flitz_ram_private_v1_gui_mailbox_probe_controls
    "${WORKSPACE_COMMAND_DIR}/pressure_workspace_gui_mailbox_v1_tests.cpp"
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
    $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
  )
  target_compile_definitions(flitz_ram_private_v1_gui_mailbox_probe_controls
    PRIVATE FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE
  )
  foreach(target IN ITEMS
    flitz_ram_private_v1_gui_mailbox_normal_controls
    flitz_ram_private_v1_gui_mailbox_probe_controls
  )
    target_link_libraries(${target}
      PRIVATE flitz_ram_private_v1_pressure_normal
      flitz_ram_private_v1_store_normal flitz_ram_common_cpu_block_v1
    )
  endforeach()
  foreach(target IN ITEMS
    flitz_ram_private_v1_gui_model_normal_controls
    flitz_ram_private_v1_gui_model_probe_controls
    flitz_ram_private_v1_gui_mailbox_normal_controls
    flitz_ram_private_v1_gui_mailbox_probe_controls
  )
    block_compile_profile(${target})
    set_target_properties(${target} PROPERTIES
      RUNTIME_OUTPUT_DIRECTORY "${binary_dir}"
    )
    target_link_options(${target} PRIVATE -fno-lto)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      target_link_options(${target} PRIVATE
        -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
      )
    endif()
    add_test(NAME ${target} COMMAND "$<TARGET_FILE:${target}>")
    set_tests_properties(${target} PROPERTIES
      WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness
    )
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      set_tests_properties(${target}
        PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0"
      )
    endif()
  endforeach()
endif()
# Separate typed transport policy and invented transport/pressure controls.
if(FLITZ_RAM_ENABLE_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_DEV)
  set(TRANSPORT_ROLE_DIR "research/private_app_cpu")
  set(FAKE_TRANSPORT_HEADER
    "pressure_workspace_gui_fake_transport_v1.hpp"
  )
  set(FAKE_TRANSPORT_TEST
    "pressure_workspace_gui_fake_transport_v1_tests.cpp"
  )
  set(NATIVE_TRANSPORT_POLICY_HEADER
    "pressure_workspace_gui_native_transport_policy_v1.hpp"
  )
  set(NATIVE_TRANSPORT_POLICY_TEST
    "pressure_workspace_gui_native_transport_policy_v1_tests.cpp"
  )
  require_exact_role(
    "${TRANSPORT_ROLE_DIR}/${FAKE_TRANSPORT_HEADER}"
    17423
    "97d92f8988bd84835cedd3a1a52c85a04e409c8d7f8f2460e13d916dfa2a82c8"
  )
  require_exact_role(
    "${TRANSPORT_ROLE_DIR}/${FAKE_TRANSPORT_TEST}"
    27759
    "86e7213534735d0ff2a89a370e95e90c3d3e0b06501fa8ec86aace205be76caa"
  )
  require_exact_role(
    "${TRANSPORT_ROLE_DIR}/${NATIVE_TRANSPORT_POLICY_HEADER}"
    12491
    "67814470ba31d5345f6266c44036537809757fd6e51c3bd4ea6ef8d353d3ca75"
  )
  require_exact_role(
    "${TRANSPORT_ROLE_DIR}/${NATIVE_TRANSPORT_POLICY_TEST}"
    124717
    "93225bc25e98417c89d45637ad01d8e8cc27ac1bac314dda281dab09d8c10b49"
  )
  add_executable(flitz_ram_private_v1_gui_transport_policy_normal_controls
    "${WORKSPACE_COMMAND_DIR}/${NATIVE_TRANSPORT_POLICY_TEST}"
  )
  add_executable(flitz_ram_private_v1_gui_transport_policy_probe_controls
    "${WORKSPACE_COMMAND_DIR}/${NATIVE_TRANSPORT_POLICY_TEST}"
  )
  target_compile_definitions(
    flitz_ram_private_v1_gui_transport_policy_probe_controls
    PRIVATE FLITZ_PRIVATE_V1_NATIVE_TRANSPORT_POLICY_TEST_PROBE
  )
  add_executable(flitz_ram_private_v1_gui_fake_transport_normal_controls
    "${WORKSPACE_COMMAND_DIR}/${FAKE_TRANSPORT_TEST}"
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
    $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
  )
  add_executable(flitz_ram_private_v1_gui_fake_transport_probe_controls
    "${WORKSPACE_COMMAND_DIR}/${FAKE_TRANSPORT_TEST}"
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
    $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
  )
  target_compile_definitions(
    flitz_ram_private_v1_gui_fake_transport_probe_controls
    PRIVATE FLITZ_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_TEST_PROBE
            FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE
  )
  foreach(target IN ITEMS
    flitz_ram_private_v1_gui_fake_transport_normal_controls
    flitz_ram_private_v1_gui_fake_transport_probe_controls
  )
    target_link_libraries(${target}
      PRIVATE flitz_ram_private_v1_pressure_normal
      flitz_ram_private_v1_store_normal flitz_ram_common_cpu_block_v1
    )
  endforeach()
  foreach(target IN ITEMS
    flitz_ram_private_v1_gui_transport_policy_normal_controls
    flitz_ram_private_v1_gui_transport_policy_probe_controls
    flitz_ram_private_v1_gui_fake_transport_normal_controls
    flitz_ram_private_v1_gui_fake_transport_probe_controls
  )
    block_compile_profile(${target})
    set_target_properties(${target} PROPERTIES
      RUNTIME_OUTPUT_DIRECTORY "${binary_dir}"
    )
    target_link_options(${target} PRIVATE -fno-lto)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      target_link_options(${target} PRIVATE
        -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
      )
    endif()
    add_test(NAME ${target} COMMAND "$<TARGET_FILE:${target}>")
    set_tests_properties(${target} PROPERTIES
      WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness
    )
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      set_tests_properties(${target}
        PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0"
      )
    endif()
  endforeach()
endif()
# Native-shaped invented API and sampler only; no Win32 or device execution.
if(FLITZ_RAM_ENABLE_PRIVATE_V1_GUI_NATIVE_SHAPED_DEV)
  set(NATIVE_SHAPED_ROLE_DIR "research/private_app_cpu")
  set(NATIVE_SHAPED_HEADER
    "pressure_workspace_gui_native_shaped_ops_v1.hpp"
  )
  set(NATIVE_SHAPED_TEST
    "pressure_workspace_gui_native_shaped_ops_v1_tests.cpp"
  )
  require_exact_role(
    "${NATIVE_SHAPED_ROLE_DIR}/${NATIVE_SHAPED_HEADER}"
    19312
    "7c89e4b2a7eed2e6e4e3f0cf99a62f626eefe6265912f78d6428a3a427b7700f"
  )
  require_exact_role(
    "${NATIVE_SHAPED_ROLE_DIR}/${NATIVE_SHAPED_TEST}"
    88676
    "aafb0221ee6d3b1f234daf7daf5ddca48f8438181ecf6bd229820f1a00deafa4"
  )
  add_executable(flitz_ram_private_v1_gui_native_shaped_normal_controls
    "${WORKSPACE_COMMAND_DIR}/${NATIVE_SHAPED_TEST}"
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
    $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
  )
  add_executable(flitz_ram_private_v1_gui_native_shaped_probe_controls
    "${WORKSPACE_COMMAND_DIR}/${NATIVE_SHAPED_TEST}"
    $<TARGET_OBJECTS:flitz_ram_private_v1_workspace_command>
    $<TARGET_OBJECTS:flitz_ram_private_v1_pressure_workspace_normal>
  )
  target_compile_definitions(
    flitz_ram_private_v1_gui_native_shaped_probe_controls
    PRIVATE FLITZ_PRIVATE_V1_NATIVE_SHAPED_TEST_PROBE
  )
  foreach(target IN ITEMS
    flitz_ram_private_v1_gui_native_shaped_normal_controls
    flitz_ram_private_v1_gui_native_shaped_probe_controls
  )
    target_link_libraries(${target}
      PRIVATE flitz_ram_private_v1_pressure_normal
      flitz_ram_private_v1_store_normal flitz_ram_common_cpu_block_v1
    )
    block_compile_profile(${target})
    set_target_properties(${target} PROPERTIES
      RUNTIME_OUTPUT_DIRECTORY "${binary_dir}"
    )
    target_link_options(${target} PRIVATE -fno-lto)
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      target_link_options(${target} PRIVATE
        -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
      )
    endif()
    add_test(NAME ${target} COMMAND "$<TARGET_FILE:${target}>")
    set_tests_properties(${target} PROPERTIES
      WORKING_DIRECTORY "${binary_dir}" TIMEOUT 300 LABELS correctness
    )
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      set_tests_properties(${target}
        PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0"
      )
    endif()
  endforeach()
endif()
# Original complete-price record-lane research only; no default dispatch.
if(FLITZ_RAM_ENABLE_COMMON_CPU_PAID_RECORD_LANE_DEV)
  require_exact_role(
    "research/common_cpu_block/owned_paid_record_lane_v1.cpp"
    18386
    "22a1a1814013e701f29a4e7c1b618f940641b86dfb93ec083df8666a539efc76"
  )
  require_exact_role(
    "research/common_cpu_block/owned_paid_record_lane_v1.hpp"
    3654
    "d89ac81e1b7de8634fc9200a057dd74199afe6aa1eb58f4eb98339825291167e"
  )
  require_exact_role(
    "research/common_cpu_block/test_owned_paid_record_lane_v1.cpp"
    19690
    "488900157e952e19eac8c556282bf6c4ad7c9d4acb029fd44af253507446e865"
  )
  add_library(flitz_ram_paid_record_lane_v1 STATIC
    owned_paid_record_lane_v1.cpp
  )
  target_include_directories(flitz_ram_paid_record_lane_v1 PRIVATE
    "${source_dir}"
    "${repo_root}/research/private_app_cpu/owned_clean_phrase"
  )
  target_link_libraries(flitz_ram_paid_record_lane_v1 PRIVATE
    flitz_ram_common_cpu_block_v1
  )
  block_compile_profile(flitz_ram_paid_record_lane_v1)
  set_target_properties(flitz_ram_paid_record_lane_v1 PROPERTIES
    ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}"
  )
  add_executable(flitz_ram_paid_record_lane_v1_controls
    test_owned_paid_record_lane_v1.cpp
  )
  target_include_directories(flitz_ram_paid_record_lane_v1_controls PRIVATE
    "${source_dir}"
    "${repo_root}/research/private_app_cpu/owned_clean_phrase"
  )
  target_link_libraries(flitz_ram_paid_record_lane_v1_controls PRIVATE
    flitz_ram_paid_record_lane_v1 flitz_ram_common_cpu_block_v1
  )
  block_compile_profile(flitz_ram_paid_record_lane_v1_controls)
  set_target_properties(flitz_ram_paid_record_lane_v1_controls PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${binary_dir}"
  )
  target_link_options(flitz_ram_paid_record_lane_v1_controls PRIVATE -fno-lto)
  if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
    target_link_options(flitz_ram_paid_record_lane_v1_controls PRIVATE
      -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
    )
  endif()
  foreach(mode IN ITEMS
    KAT CASE0 CASE1 CASE2 CASE3 CASE4 CASE5 CASE6 CASE7 CASE8
  )
    add_test(NAME "flitz_ram_paid_record_lane_v1_${mode}"
      COMMAND "$<TARGET_FILE:flitz_ram_paid_record_lane_v1_controls>" "${mode}"
    )
    set_tests_properties("flitz_ram_paid_record_lane_v1_${mode}" PROPERTIES
      WORKING_DIRECTORY "${binary_dir}" TIMEOUT 480 LABELS correctness
      RUN_SERIAL TRUE
    )
    if(FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_SANITIZERS)
      set_tests_properties("flitz_ram_paid_record_lane_v1_${mode}"
        PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0"
      )
    endif()
  endforeach()
endif()
# No install, package, external dependency, product/default or device target.
# Direct three-TU correctness is separately observed;
# CMake/archive are not yet qualified.
# Windows is blocked before project until
# a separate physical launcher is qualified.
