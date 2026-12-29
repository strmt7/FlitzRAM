cmake_minimum_required(VERSION 3.25)

# Explicit independent clean V3 development archive and correctness witnesses.
# No root build, product default, install,
# package, native device or Store route.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" source_dir)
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
option(FLITZ_RAM_ENABLE_CLEAN_OWNER_V3_DEV
  "Admit separate original clean owner research targets" OFF)
if(NOT FLITZ_RAM_ENABLE_CLEAN_OWNER_V3_DEV)
  message(FATAL_ERROR
    "Explicit standalone development opt-in required; not a product mode.")
endif()
project(FlitzRamOwnedCleanV3Dev LANGUAGES CXX)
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
    "Select the separately qualified GNU 14.2.0 x64 direct profile; "
    "no default flags or LTO."
  )
endif()
option(FLITZ_RAM_CLEAN_OWNER_V3_SANITIZERS "Select separate ASan/UBSan controls"
  OFF)

# Require a canonical source role and its exact extent and SHA-256.
function(require_exact_role relative extent digest)
  set(path "${repo_root}/${relative}")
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
  "research/decimal_lane/context_rank/cr_joint_literal_frame.hpp" 18753
    "150b662c71824f8af544997ab4b92112c220cb6f37c96ccecbc589609bc3d4d5")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_frame.hpp" 11826
    "85afb195a08e614ca8ddc85006812766903dfbaf899404fa783b71e49fee26ec")
require_exact_role("research/decimal_lane/context_rank/context_rank_frame.hpp"
  11003
    "60b9be936defadd2d1d7ee661ea2566c2d5a98881ca7d74c39fc14fe4badc18d")
require_exact_role(
  "research/decimal_lane/adaptive_context/adaptive_context_frame.hpp" 11466
    "467eb3d021385715954c74b1a15427eb105045836ded53ef49e6c869bac44214")
require_exact_role(
  "research/decimal_lane/adaptive_context/adaptive_context_reference.hpp" 12733
    "50f78e3cb3cd75c565a781cab3207ef5433b2b7d672f05e6eb2c2fb6b7340e3b")
require_exact_role(
  "research/decimal_lane/context_rank/context_rank_reference.hpp" 15402
    "b12de86c4eaccb9c9565152076715a7a15ab3f2e31d926319eba2366404ad5a2")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_reference.hpp" 17894
    "45b95d0d02a15a779cf4e6d2a8dd38b846a0aafc6d07d5b127fd3fde71474e09")
require_exact_role("research/decimal_lane/context_rank/cr_jl_reference.hpp"
  16576
    "0a02a766ab47697089be0a8257287a8171c74a096cd7a6af5646e80bc815e6b2")
require_exact_role("research/decimal_lane/context_rank/cr_jl_types.hpp" 1579
    "2dd255743f43df0829cea98c5f6f7d8a72c53c4537b5059cd71f4072c3cd1c65")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_literal_frame_oracle.hpp" 19065
    "1906b22e3c34689169e1af19bae66f89792ca60594aa744efbcc41844eadffc0")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_frame_oracle.hpp" 11509
    "10352a4984b359c54a795e29a96dc165e082831e8b15e9854592fcf334469480")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_oracle.hpp" 17566
    "7344c479f733d233decfe773fca762060b9bacb741f296e6c61cbee0d94bbc5e")
require_exact_role(
  "research/decimal_lane/context_rank/context_rank_frame_oracle.hpp" 11312
    "11a83e720194730cdadcb663fbaab2a4d1a0126ffaab94787c63077f49e80575")
require_exact_role("research/decimal_lane/context_rank/context_rank_oracle.hpp"
  12302
    "a73e03dd90074ee96255c77852af45619d378ea64d17ec934ac9e1a99ab9d1c3")
require_exact_role(
  "research/decimal_lane/adaptive_context/adaptive_context_oracle.hpp" 8623
    "3bd7c03ced28c426d79825a7c0524b01f21dafafa47c945238728f420feb48fa")
require_exact_role("research/decimal_lane/context_rank/cr_jl_oracle.hpp" 16867
    "f8c4de6038ecd04def57cae534dd03bf226981d128b78ba7fbd39062a7890627")
require_exact_role("research/decimal_lane/context_rank/cr_joint_tail_frame.hpp"
  18646
    "fa8e60e1313a32b5970ae3d57400d16f0917765a618e73f838962af657504eeb")
require_exact_role("research/decimal_lane/context_rank/cr_jt_reference.hpp"
  14102
    "64a8bf7bdb47c9cd4c6726b72aa2fb0e967b275242d5234b7a0e1676db40be45")
require_exact_role("research/decimal_lane/context_rank/cr_jt_types.hpp" 2258
    "0ba6b7b001d4ff8b79fe9fdb742ff551c9761a977a12d5285eaea7d72e3bdff9")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_tail_frame_oracle.hpp" 17087
    "c06db97dcbfdaf3d1bdfbba8be804112e042c190ee6ff06e150ccc27dd5733ab")
require_exact_role("research/decimal_lane/context_rank/cr_jt_oracle.hpp" 13366
    "36993df8a686b4aea41e0b28083de69997fe33bc1871a21825acd5937b8c7575")
require_exact_role("research/private_app_cpu/owned_hybrid_block.hpp" 21655
    "dc543b1c55c916319278906d807b96e031a4da422de06fbfda144f672442f21d")
require_exact_role("research/adaptive_page/owned_adaptive_arena.hpp" 13064
    "2851f2a9956775551936722f00d269736035df136949e99829c88cd921ab4f78")
require_exact_role("research/adaptive_page/owned_adaptive_buffer.hpp" 13051
    "5802df0fc9d52a094521f831e35ee3710d2bbee4b9406ce51106fe118ca4586b")
require_exact_role("research/adaptive_page/owned_adaptive_page.hpp" 122892
    "5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd")
require_exact_role("research/adaptive_page/adaptive_page.hpp" 12501
    "66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8")
require_exact_role(
  "research/decimal_lane/tagged_context/tagged_direct_frame.hpp" 6142
    "5d22ce9f29a5954695ec78a088d58b464a45a035d301eafa4e1451d5667ed800")
require_exact_role(
  "research/decimal_lane/tagged_context/tagged_context_reference.hpp" 11214
    "41eb3a9de6db89ea737977146b8f0e4b2e327abd8b7c7d9d601ce303416d97de")
require_exact_role(
  "research/decimal_lane/tagged_context/tagged_direct_frame_oracle.hpp" 5299
    "493ac5576526ab7045d4e385148ad5a25435dd23ef5da023ef3454cfb5040eee")
require_exact_role(
  "research/decimal_lane/tagged_context/tagged_context_oracle.hpp" 11164
    "b5c630b3a1f9e18ff6b04ed8694f701a8c9b54da20d27800c127137de733ae90")
require_exact_role(
  "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_facade_gate.hpp"
  1339
    "f885801e7786f8501db609d4aacf7808e02620dde564cd0dea4972aa648b6a36")
require_exact_role(
  "research/decimal_lane/adaptive_context/phrase_dependency_profile.hpp" 1308
    "5add6c1f5de679dbb35c6751b99e6519162eac5ecc17c6c338f1f1a9d5e604e6")
require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp"
  22230
    "cf21ef973b481e3ff59ebf24a4a97cfc4a92f23048836ea511fb22c6e8df673b")
require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_wire_primitives.hpp" 2199
    "9e2cb1dde3919306bb7dedcd53ff7d7bc8517b92964607aead5f2224a94e77e9")
require_exact_role("research/private_app_cpu/owned_v3/owned_v3_api.cpp" 18833
    "ce5bdfcff731d14d916bfe8873ad2b03459086fa696a4f63f1b9727f44bd7736")
require_exact_role("research/private_app_cpu/owned_v3/owned_v3_api.hpp" 3738
    "c217859c3dbf0b4f56a4516406b719dc3ab173d660252be084e4da938ea5b1c5")
require_exact_role("research/private_app_cpu/owned_v3/owned_v3_codec.hpp" 13006
    "1a4540960be6da21a37fda2d88a984a294404ce8fb3d4768c7cf8ca477cdd2f3")
require_exact_role("research/private_app_cpu/owned_v3/owned_v3_owner_tests.cpp"
  22101
    "bff7c1b4d18612f164646fc103340528dcd3078c448cea253a2f65f8ee2c6b5f")
require_exact_role("research/private_app_cpu/owned_v3/owned_v3_record.hpp" 10820
    "7464259fd5e12da2e29ebbb7780af8e31a7e17733b2365e0bbb812ff1018379d")
require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp" 4031
    "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_frame_tests.cpp" 13508
    "811d642f8039c073681f9fb4f08ea6147c6710f99ab25e57f07123c080dd70ff")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_literal_frame_tests.cpp" 36310
    "5c4b5f9458a1f3ca25c925955b28a4139e8fc25b7a29e67aa1a53cfbcd08841a")
require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_tail_frame_tests.cpp" 62525
    "dd4582c404f683fbdf7db310c92c0feb2bce65e5a39b12e212d4d200f7880208")
require_exact_role("research/private_app_cpu/owned_v3/owned_v3_record_tests.cpp"
  25153
    "870bdae91fb3a4e4550ff0ec3f88216257216645d80d16fe1da34ef165b93979")
require_exact_role(
  "research/private_app_cpu/owned_v2_geometry/owned_v2_record.hpp" 10466
    "a7f3bf14e9f4a74dbe566864be4ad6574391205fa82c0ee581b17f00286e4fa0")

# One implementation TU and opaque API. Tests
# never combine old/clean profile objects.
add_library(flitz_ram_owned_v3_dev STATIC "${source_dir}/owned_v3_api.cpp")
target_compile_definitions(flitz_ram_owned_v3_dev PRIVATE
  FLITZ_RAM_CLEAN_PHRASE_PROFILE=1)
target_include_directories(flitz_ram_owned_v3_dev PUBLIC "${source_dir}")
target_compile_features(flitz_ram_owned_v3_dev PUBLIC cxx_std_20)
add_executable(flitz_ram_owned_v3_controls
  "${source_dir}/owned_v3_owner_tests.cpp")
target_link_libraries(flitz_ram_owned_v3_controls PRIVATE flitz_ram_owned_v3_dev
)
add_executable(flitz_ram_owned_v3_geometry
  "${source_dir}/owned_v3_record_tests.cpp")
target_include_directories(flitz_ram_owned_v3_geometry PRIVATE
    "${repo_root}/research/private_app_cpu/owned_v2_geometry")

set(RANK_DIR "${repo_root}/research/decimal_lane/context_rank")
add_executable(flitz_ram_owned_v3_js
  "${RANK_DIR}/cr_joint_schedule_frame_tests.cpp")
add_executable(flitz_ram_owned_v3_jl
  "${RANK_DIR}/cr_joint_literal_frame_tests.cpp")
add_executable(flitz_ram_owned_v3_jt "${RANK_DIR}/cr_joint_tail_frame_tests.cpp"
)
foreach(target IN ITEMS flitz_ram_owned_v3_js flitz_ram_owned_v3_jl
  flitz_ram_owned_v3_jt)
  target_compile_definitions("${target}" PRIVATE
    FLITZ_RAM_CLEAN_PHRASE_PROFILE=1)
endforeach()

set(TEST_TARGETS flitz_ram_owned_v3_controls flitz_ram_owned_v3_geometry
    flitz_ram_owned_v3_js flitz_ram_owned_v3_jl flitz_ram_owned_v3_jt)
foreach(target IN ITEMS flitz_ram_owned_v3_dev ${TEST_TARGETS})
  target_compile_features("${target}" PRIVATE cxx_std_20)
  target_include_directories("${target}" PRIVATE
        "${repo_root}" "${RANK_DIR}"
        "${repo_root}/research/decimal_lane/adaptive_context"
        "${repo_root}/research/adaptive_page"
        "${repo_root}/research/decimal_lane/tagged_context"
        "${repo_root}/research/private_app_cpu/owned_clean_phrase")
  set_target_properties("${target}" PROPERTIES
        CXX_EXTENSIONS OFF
        INTERPROCEDURAL_OPTIMIZATION FALSE
        RUNTIME_OUTPUT_DIRECTORY "${binary_dir}"
        ARCHIVE_OUTPUT_DIRECTORY "${binary_dir}")
  target_compile_options("${target}" PRIVATE
        -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror
    -fno-lto)
  if(NOT target STREQUAL "flitz_ram_owned_v3_dev")
    target_link_options("${target}" PRIVATE -fno-lto)
  endif()
  if(FLITZ_RAM_CLEAN_OWNER_V3_SANITIZERS)
    target_compile_options("${target}" PRIVATE
            -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
      -fno-sanitize-recover=all)
    if(NOT target STREQUAL "flitz_ram_owned_v3_dev")
      target_link_options("${target}" PRIVATE -fsanitize=address,undefined
        -fno-sanitize-recover=all)
    endif()
  else()
    target_compile_options("${target}" PRIVATE -O2)
  endif()
endforeach()

# These five standalone correctness tests are not automatic product builds.
# Actual CMake invocation and other platforms require separate qualification.
enable_testing()
foreach(target IN LISTS TEST_TARGETS)
  add_test(NAME "${target}" COMMAND "$<TARGET_FILE:${target}>")
  set_tests_properties("${target}" PROPERTIES
        WORKING_DIRECTORY "${binary_dir}" TIMEOUT 120 LABELS correctness)
endforeach()
