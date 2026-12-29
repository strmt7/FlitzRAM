cmake_minimum_required(VERSION 3.25)

# Original exact explicit clean CR-JR complete
# successor correctness only. No product defaults.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" source_dir)
file(REAL_PATH "${source_dir}/../../../.." repo_root)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" binary_dir)
string(FIND "${binary_dir}/" "${repo_root}/" inside_repo)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL source_dir
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL binary_dir
   OR inside_repo EQUAL 0)
  message(FATAL_ERROR
    "Select this standalone source and a fresh canonical external build.")
endif()

option(FLITZ_RAM_ENABLE_CR_JR_COMPLETE_DEV
  "Admit the separate explicit original clean CR-JR successor controls" OFF)
if(NOT FLITZ_RAM_ENABLE_CR_JR_COMPLETE_DEV)
  message(FATAL_ERROR
    "Explicit standalone development opt-in required; not a product mode.")
endif()
project(FlitzRamCrJrCompleteDev LANGUAGES CXX)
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
option(FLITZ_RAM_CR_JR_COMPLETE_SANITIZERS "Select separate ASan/UBSan controls"
  OFF)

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
      "Original source role changed; requalification required.")
  endif()
endfunction()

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
require_exact_role(
  "research/decimal_lane/context_rank/context_rank_frame_oracle.hpp" 11312
    "11a83e720194730cdadcb663fbaab2a4d1a0126ffaab94787c63077f49e80575")
require_exact_role("research/decimal_lane/context_rank/context_rank_frame.hpp"
  11003
    "60b9be936defadd2d1d7ee661ea2566c2d5a98881ca7d74c39fc14fe4badc18d")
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
  "research/decimal_lane/context_rank/cr_joint_literal_frame_oracle.hpp" 19065
    "1906b22e3c34689169e1af19bae66f89792ca60594aa744efbcc41844eadffc0")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_literal_frame.hpp" 18753
    "150b662c71824f8af544997ab4b92112c220cb6f37c96ccecbc589609bc3d4d5")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_frame_oracle.hpp" 15647
    "120e1a5268f1e3e64d852db0bc355f41ffd8a6e8c8b90819bc32fbc0d5bc0b7e")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_frame_tests.cpp" 63419
    "37aed20fd069d340da2e432326ba3762b8ab508be6bc3f3c6000eb4f2b261095")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_frame.hpp" 16072
    "975b2d7e8d346ccd777a895a7ca09af1737a14b7f68871af45c23b3d8fb641eb")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_oracle.hpp" 18893
    "c1838a4b1eb2a56ae37c7802cd6410f4c0c346be40aaa8a9534558f3c01e308a")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_reference.hpp" 18339
    "cf3a81814f4e09a87a4280496140b16541ecb1bdb034b8a36e050fb2ddf45423")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_frame_oracle.hpp" 11509
    "10352a4984b359c54a795e29a96dc165e082831e8b15e9854592fcf334469480")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_frame.hpp" 11826
    "85afb195a08e614ca8ddc85006812766903dfbaf899404fa783b71e49fee26ec")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_oracle.hpp" 17566
    "7344c479f733d233decfe773fca762060b9bacb741f296e6c61cbee0d94bbc5e")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_reference.hpp" 17894
    "45b95d0d02a15a779cf4e6d2a8dd38b846a0aafc6d07d5b127fd3fde71474e09")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_tail_frame_oracle.hpp" 17087
    "c06db97dcbfdaf3d1bdfbba8be804112e042c190ee6ff06e150ccc27dd5733ab")
require_exact_role("research/decimal_lane/context_rank/cr_joint_tail_frame.hpp"
  18646
    "fa8e60e1313a32b5970ae3d57400d16f0917765a618e73f838962af657504eeb")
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
  "research/private_app_cpu/owned_clean_phrase/owned_wire_primitives.hpp" 2199
    "9e2cb1dde3919306bb7dedcd53ff7d7bc8517b92964607aead5f2224a94e77e9")

# Exact standalone compile profile: the prior
# legacy include branch is not selected.
function(add_clean_control name source)
  add_executable(${name} "${repo_root}/${source}")
  target_compile_features(${name} PRIVATE cxx_std_20)
  target_compile_definitions(${name} PRIVATE FLITZ_RAM_CLEAN_PHRASE_PROFILE=1)
  target_include_directories(${name} PRIVATE
        "${repo_root}"
        "${repo_root}/research/decimal_lane/adaptive_context")
  set_target_properties(${name} PROPERTIES CXX_EXTENSIONS OFF
        INTERPROCEDURAL_OPTIMIZATION FALSE RUNTIME_OUTPUT_DIRECTORY
    "${binary_dir}"
  )
  target_compile_options(${name} PRIVATE -Wall -Wextra -Wpedantic -Wconversion
        -Wsign-conversion -Wshadow -Werror -fno-lto)
  target_link_options(${name} PRIVATE -fno-lto)
  if(FLITZ_RAM_CR_JR_COMPLETE_SANITIZERS)
    target_compile_options(${name} PRIVATE -O1 -g -fsanitize=address,undefined
            -fno-omit-frame-pointer -fno-sanitize-recover=all)
    target_link_options(${name} PRIVATE -fsanitize=address,undefined
      -fno-sanitize-recover=all)
  else()
    target_compile_options(${name} PRIVATE -O2)
  endif()
  add_test(NAME ${name} COMMAND "$<TARGET_FILE:${name}>")
  set_tests_properties(${name} PROPERTIES WORKING_DIRECTORY "${binary_dir}"
    TIMEOUT 120 LABELS correctness)
endfunction()

enable_testing()
add_clean_control(flitz_ram_cr_jr_complete_controls
    "research/decimal_lane/context_rank/cr_joint_residual_frame_tests.cpp")
# No product, archive, install, device, package, supplier or default target.
# Direct compiler fixtures are separately
# verified; CMake invocation remains unobserved.
