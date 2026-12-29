cmake_minimum_required(VERSION 3.25)

# Standalone optional exact-rank research witness. No maintained target
# registers or links this private implementation translation unit.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" RANK_SOURCE)
file(REAL_PATH "${RANK_SOURCE}/../../.." RANK_REPO)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" RANK_BINARY)
cmake_path(IS_PREFIX RANK_REPO "${RANK_BINARY}" NORMALIZE RANK_INSIDE)
cmake_path(IS_PREFIX RANK_BINARY "${RANK_REPO}" NORMALIZE RANK_ANCESTOR)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL RANK_SOURCE
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL RANK_BINARY
   OR RANK_INSIDE OR RANK_ANCESTOR)
  message(FATAL_ERROR "Select a canonical standalone external research build.")
endif()

# Refuse explicitly supplied project/toolchain injections even when disabled.
# The separate physical launcher must also prove a fresh external cache.
if(NOT "${CMAKE_TOOLCHAIN_FILE}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_INCLUDE}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_INCLUDE_BEFORE}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_TOP_LEVEL_INCLUDES}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_FlitzExactRankResearch_INCLUDE}" STREQUAL ""
   OR NOT "${CMAKE_PROJECT_FlitzExactRankResearch_INCLUDE_BEFORE}" STREQUAL ""
   OR NOT "${CMAKE_USER_MAKE_RULES_OVERRIDE}" STREQUAL ""
   OR NOT "${CMAKE_USER_MAKE_RULES_OVERRIDE_CXX}" STREQUAL ""
   OR NOT "${CMAKE_MODULE_PATH}" STREQUAL ""
   OR NOT "${CMAKE_CXX_COMPILER_LAUNCHER}" STREQUAL ""
   OR NOT "${CMAKE_CXX_LINKER_LAUNCHER}" STREQUAL "")
  message(FATAL_ERROR "No supplied project or toolchain injection is admitted.")
endif()

option(FLITZ_ENABLE_EXACT_RANK_RESEARCH
       "Enable the separate private exact-rank parity witnesses" OFF)
option(FLITZ_EXACT_RANK_RESEARCH_SANITIZERS
       "Use the separate ASan/UBSan witness profile" OFF)

if(NOT FLITZ_ENABLE_EXACT_RANK_RESEARCH)
  project(FlitzExactRankResearch LANGUAGES NONE)
  return()
endif()

# A separately admitted physical launcher must bind the tool and source
# identities and forbid injected environment/cache/project scripts.
if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_GENERATOR STREQUAL "Ninja"
   OR NOT "${CMAKE_GENERATOR_PLATFORM}" STREQUAL ""
   OR NOT "${CMAKE_GENERATOR_TOOLSET}" STREQUAL "")
  message(FATAL_ERROR "Select the exact GNU/Linux Ninja research route.")
endif()
foreach(ROLE_NAME IN ITEMS
        CMAKE_CXX_COMPILER CMAKE_MAKE_PROGRAM CMAKE_LINKER
        CMAKE_AR CMAKE_RANLIB)
  if(NOT IS_ABSOLUTE "${${ROLE_NAME}}")
    message(FATAL_ERROR "Explicit absolute admitted tool path required.")
  endif()
  file(REAL_PATH "${${ROLE_NAME}}" ROLE_CANONICAL)
  if(NOT ROLE_CANONICAL STREQUAL "${${ROLE_NAME}}"
     OR IS_SYMLINK "${${ROLE_NAME}}"
     OR NOT EXISTS "${${ROLE_NAME}}"
     OR IS_DIRECTORY "${${ROLE_NAME}}")
    message(FATAL_ERROR "Exact canonical ordinary tool path required.")
  endif()
endforeach()

project(FlitzExactRankResearch LANGUAGES NONE)
enable_language(CXX)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
   OR NOT CMAKE_CXX_COMPILER_VERSION VERSION_EQUAL "14.2.0"
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$"
   OR CMAKE_CROSSCOMPILING OR CMAKE_CONFIGURATION_TYPES
   OR NOT CMAKE_BUILD_TYPE STREQUAL ""
   OR NOT CMAKE_CXX_FLAGS STREQUAL "" OR NOT CMAKE_EXE_LINKER_FLAGS STREQUAL ""
   OR CMAKE_INTERPROCEDURAL_OPTIMIZATION)
  message(FATAL_ERROR "Select separate exact x64 GNU/Linux research tools.")
endif()

# Bind the complete prior/selected closed source roles before registering
# either separate witness target. No core source is copied or changed.
function(rank_require_exact_role NAME EXTENT DIGEST)
  set(ROLE_PATH "${RANK_REPO}/${NAME}")
  file(REAL_PATH "${ROLE_PATH}" ROLE_CANONICAL)
  if(NOT ROLE_CANONICAL STREQUAL ROLE_PATH
     OR IS_SYMLINK "${ROLE_PATH}"
     OR NOT EXISTS "${ROLE_PATH}"
     OR IS_DIRECTORY "${ROLE_PATH}")
    message(FATAL_ERROR "Exact ordinary exact-rank source role required.")
  endif()
  file(SIZE "${ROLE_PATH}" ROLE_EXTENT)
  file(SHA256 "${ROLE_PATH}" ROLE_DIGEST)
  if(NOT ROLE_EXTENT EQUAL EXTENT OR NOT ROLE_DIGEST STREQUAL DIGEST)
    message(FATAL_ERROR "Exact-rank source changed; requalification required.")
  endif()
endfunction()

rank_require_exact_role(
  "research/common_cpu_block/block_codec_v1.cpp"
  27906 "c8a5ae8e77ea326d8fbf3b2270e1ca9cc3a4f4473634a8f5633ed457424e088f"
)
rank_require_exact_role(
  "research/common_cpu_block/block_codec_v1.hpp"
  3194 "4f141e3f81a536f1ab9c6c5969e69758e8d1ac2bc55883c8608578b6fd771dbe"
)
rank_require_exact_role(
  "research/common_cpu_block/block_codec_v1_exact_rank_candidate.cpp"
  5944 "aa2ad57fe4e4a35520cf18e6e4756b81b1cc517154d884be150188606bd7155b"
)
rank_require_exact_role(
  "research/common_cpu_block/block_codec_v1_exact_rank_candidate.hpp"
  845 "d8add3c75e73936931baea89a59bc027eb719812531a1c1d4d42954f1148a7d8"
)
rank_require_exact_role(
  "research/common_cpu_block/block_codec_v1_exact_rank_candidate_tests.cpp"
  22661 "f8d6cfa12284a497380cfdc78d6512eafe21dcaecea208b8341ac7a9d3578a17"
)
rank_require_exact_role(
  "research/common_cpu_block/block_codec_v1_fast_nomatch.hpp"
  837 "0426453b861402b385ca0fb3972e9e6c2b84d29890923a495c37c0a7bd51bdee"
)
rank_require_exact_role(
  "research/common_cpu_block/block_codec_v1_test_fixtures.hpp"
  15165 "99abf6fdc1768725b5cd49017d6c0ef749005f9ba51cd3c25e7a498269db0f25"
)
rank_require_exact_role(
  "research/common_cpu_block/block_codec_v1_wire.hpp"
  9047 "870c1c8ffda16a3132810133a09bc1bbe2fe3ea167637c98a5805dd4be3aa908"
)
rank_require_exact_role(
  "research/decimal_lane/adaptive_context/adaptive_context_frame.hpp"
  11466 "467eb3d021385715954c74b1a15427eb105045836ded53ef49e6c869bac44214"
)
rank_require_exact_role(
  "research/decimal_lane/adaptive_context/adaptive_context_oracle.hpp"
  8623 "3bd7c03ced28c426d79825a7c0524b01f21dafafa47c945238728f420feb48fa"
)
rank_require_exact_role(
  "research/decimal_lane/adaptive_context/adaptive_context_reference.hpp"
  12733 "50f78e3cb3cd75c565a781cab3207ef5433b2b7d672f05e6eb2c2fb6b7340e3b"
)
rank_require_exact_role(
  "research/decimal_lane/adaptive_context/phrase_dependency_profile.hpp"
  1308 "5add6c1f5de679dbb35c6751b99e6519162eac5ecc17c6c338f1f1a9d5e604e6"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/context_rank_frame.hpp"
  11003 "60b9be936defadd2d1d7ee661ea2566c2d5a98881ca7d74c39fc14fe4badc18d"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/context_rank_frame_oracle.hpp"
  11312 "11a83e720194730cdadcb663fbaab2a4d1a0126ffaab94787c63077f49e80575"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/context_rank_oracle.hpp"
  12302 "a73e03dd90074ee96255c77852af45619d378ea64d17ec934ac9e1a99ab9d1c3"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/context_rank_reference.hpp"
  15402 "b12de86c4eaccb9c9565152076715a7a15ab3f2e31d926319eba2366404ad5a2"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_jl_oracle.hpp"
  16867 "f8c4de6038ecd04def57cae534dd03bf226981d128b78ba7fbd39062a7890627"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_jl_reference.hpp"
  16576 "0a02a766ab47697089be0a8257287a8171c74a096cd7a6af5646e80bc815e6b2"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_jl_types.hpp"
  1579 "2dd255743f43df0829cea98c5f6f7d8a72c53c4537b5059cd71f4072c3cd1c65"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_literal_frame.hpp"
  18753 "150b662c71824f8af544997ab4b92112c220cb6f37c96ccecbc589609bc3d4d5"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_literal_frame_oracle.hpp"
  19065 "1906b22e3c34689169e1af19bae66f89792ca60594aa744efbcc41844eadffc0"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_frame.hpp"
  16072 "975b2d7e8d346ccd777a895a7ca09af1737a14b7f68871af45c23b3d8fb641eb"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_frame_oracle.hpp"
  15647 "120e1a5268f1e3e64d852db0bc355f41ffd8a6e8c8b90819bc32fbc0d5bc0b7e"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_oracle.hpp"
  18893 "c1838a4b1eb2a56ae37c7802cd6410f4c0c346be40aaa8a9534558f3c01e308a"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_reference.hpp"
  18339 "cf3a81814f4e09a87a4280496140b16541ecb1bdb034b8a36e050fb2ddf45423"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_frame.hpp"
  11826 "85afb195a08e614ca8ddc85006812766903dfbaf899404fa783b71e49fee26ec"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_frame_oracle.hpp"
  11509 "10352a4984b359c54a795e29a96dc165e082831e8b15e9854592fcf334469480"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_oracle.hpp"
  17566 "7344c479f733d233decfe773fca762060b9bacb741f296e6c61cbee0d94bbc5e"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_reference.hpp"
  17894 "45b95d0d02a15a779cf4e6d2a8dd38b846a0aafc6d07d5b127fd3fde71474e09"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_tail_frame.hpp"
  18646 "fa8e60e1313a32b5970ae3d57400d16f0917765a618e73f838962af657504eeb"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_tail_frame_oracle.hpp"
  17087 "c06db97dcbfdaf3d1bdfbba8be804112e042c190ee6ff06e150ccc27dd5733ab"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_jt_oracle.hpp"
  13366 "36993df8a686b4aea41e0b28083de69997fe33bc1871a21825acd5937b8c7575"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_jt_reference.hpp"
  14102 "64a8bf7bdb47c9cd4c6726b72aa2fb0e967b275242d5234b7a0e1676db40be45"
)
rank_require_exact_role(
  "research/decimal_lane/context_rank/cr_jt_types.hpp"
  2258 "0ba6b7b001d4ff8b79fe9fdb742ff551c9761a977a12d5285eaea7d72e3bdff9"
)
rank_require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_exact_rank_ladder.hpp"
  15922 "de1b534be0db4aad7d4acf73e3118d1544a972999c42ae0bc73a915e3e4b5704"
)
rank_require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_exact_rank_ladder_tests.cpp"
  20362 "16fff6f37b642d0058960a74de638cc2eef3bd6aa3ebcacd4f2f42d9c21125ef"
)
rank_require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp"
  22230 "cf21ef973b481e3ff59ebf24a4a97cfc4a92f23048836ea511fb22c6e8df673b"
)
rank_require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp"
  4031 "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d"
)
rank_require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_wire_primitives.hpp"
  2199 "9e2cb1dde3919306bb7dedcd53ff7d7bc8517b92964607aead5f2224a94e77e9"
)

set(RANK_COMMON "${RANK_REPO}/research/common_cpu_block")
set(RANK_CLEAN "${RANK_REPO}/research/private_app_cpu/owned_clean_phrase")
set(RANK_CONTEXT "${RANK_REPO}/research/decimal_lane/context_rank")
set(RANK_ADAPTIVE "${RANK_REPO}/research/decimal_lane/adaptive_context")

add_executable(
  flitz_exact_rank_primitive_tests
  "${RANK_CLEAN}/owned_exact_rank_ladder_tests.cpp"
)
# Never link the maintained V1 library here. The private research TU alone
# includes the original implementation once, then its private alternative.
add_executable(
  flitz_exact_rank_full_v1_tests
  "${RANK_COMMON}/block_codec_v1_exact_rank_candidate.cpp"
  "${RANK_COMMON}/block_codec_v1_exact_rank_candidate_tests.cpp"
)
target_compile_definitions(
  flitz_exact_rank_full_v1_tests PRIVATE FLITZ_RAM_CLEAN_PHRASE_PROFILE=1
)
target_include_directories(
  flitz_exact_rank_full_v1_tests PRIVATE
  "${RANK_COMMON}" "${RANK_CLEAN}" "${RANK_CONTEXT}" "${RANK_ADAPTIVE}"
)
foreach(RANK_TARGET IN ITEMS
        flitz_exact_rank_primitive_tests flitz_exact_rank_full_v1_tests)
  target_compile_features("${RANK_TARGET}" PRIVATE cxx_std_20)
  set_target_properties("${RANK_TARGET}" PROPERTIES CXX_EXTENSIONS OFF)
  target_compile_options(
    "${RANK_TARGET}" PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
    -Werror -fno-lto -pthread
  )
  target_link_options("${RANK_TARGET}" PRIVATE -fno-lto -pthread)
  if(FLITZ_EXACT_RANK_RESEARCH_SANITIZERS)
    target_compile_options(
      "${RANK_TARGET}" PRIVATE
      -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
      -fno-omit-frame-pointer -fno-pie
    )
    target_link_options(
      "${RANK_TARGET}" PRIVATE
      -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
    )
  else()
    target_compile_options("${RANK_TARGET}" PRIVATE -O2)
  endif()
endforeach()

set(RANK_PRIMITIVE_TIMEOUT 300)
set(RANK_FULL_TIMEOUT 900)
if(FLITZ_EXACT_RANK_RESEARCH_SANITIZERS)
  set(RANK_PRIMITIVE_TIMEOUT 600)
  set(RANK_FULL_TIMEOUT 1200)
endif()

enable_testing()
add_test(NAME exact_rank_primitive_kat
         COMMAND flitz_exact_rank_primitive_tests KAT)
add_test(NAME exact_rank_full_v1_kat
         COMMAND flitz_exact_rank_full_v1_tests KAT)
set(RANK_PRIMITIVE_TESTS exact_rank_primitive_kat)
set(RANK_FULL_TESTS exact_rank_full_v1_kat)
foreach(RANK_CASE RANGE 0 14)
  add_test(NAME "exact_rank_primitive_case_${RANK_CASE}"
           COMMAND flitz_exact_rank_primitive_tests CASE "${RANK_CASE}")
  add_test(NAME "exact_rank_full_v1_case_${RANK_CASE}"
           COMMAND flitz_exact_rank_full_v1_tests CASE "${RANK_CASE}")
  list(APPEND RANK_PRIMITIVE_TESTS "exact_rank_primitive_case_${RANK_CASE}")
  list(APPEND RANK_FULL_TESTS "exact_rank_full_v1_case_${RANK_CASE}")
endforeach()
set_tests_properties(${RANK_PRIMITIVE_TESTS} PROPERTIES
                     TIMEOUT "${RANK_PRIMITIVE_TIMEOUT}")
set_tests_properties(${RANK_FULL_TESTS} PROPERTIES
                     TIMEOUT "${RANK_FULL_TIMEOUT}")
if(FLITZ_EXACT_RANK_RESEARCH_SANITIZERS)
  set_tests_properties(
    ${RANK_PRIMITIVE_TESTS} ${RANK_FULL_TESTS} PROPERTIES ENVIRONMENT
    "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1;UBSAN_OPTIONS=halt_on_error=1"
  )
endif()
