cmake_minimum_required(VERSION 3.25)

# Standalone optional app-owned volatile workspace witness only. No product,
# native sampler, provider, driver or maintained legacy target links this.
# The explicit console contract uses an invented sampler in this graph.
file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" OWNED_BUFFER_SOURCE)
file(REAL_PATH "${OWNED_BUFFER_SOURCE}/../../.." OWNED_BUFFER_REPO)
file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" OWNED_BUFFER_BINARY)
cmake_path(IS_PREFIX OWNED_BUFFER_REPO "${OWNED_BUFFER_BINARY}"
  NORMALIZE OWNED_BUFFER_INSIDE
)
cmake_path(IS_PREFIX OWNED_BUFFER_BINARY "${OWNED_BUFFER_REPO}"
  NORMALIZE OWNED_BUFFER_ANCESTOR
)
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
   OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL OWNED_BUFFER_SOURCE
   OR NOT CMAKE_CURRENT_BINARY_DIR STREQUAL OWNED_BUFFER_BINARY
   OR OWNED_BUFFER_INSIDE OR OWNED_BUFFER_ANCESTOR)
  message(FATAL_ERROR "Select a canonical standalone external research build.")
endif()

# A separate physical launcher must prove the fresh build cache, source,
# generator and every admitted stock tool. Refuse explicit injection.
foreach(INJECTION IN ITEMS
    CMAKE_TOOLCHAIN_FILE CMAKE_PROJECT_INCLUDE CMAKE_PROJECT_INCLUDE_BEFORE
    CMAKE_PROJECT_TOP_LEVEL_INCLUDES
    CMAKE_PROJECT_FlitzRamOwnedBufferResearch_INCLUDE
    CMAKE_PROJECT_FlitzRamOwnedBufferResearch_INCLUDE_BEFORE
    CMAKE_USER_MAKE_RULES_OVERRIDE CMAKE_USER_MAKE_RULES_OVERRIDE_CXX
    CMAKE_MODULE_PATH CMAKE_CXX_COMPILER_LAUNCHER CMAKE_CXX_LINKER_LAUNCHER
    CMAKE_CXX_COMPILER_ARG1 CMAKE_SYSROOT CMAKE_SYSROOT_COMPILE
    CMAKE_SYSROOT_LINK
    CMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES CMAKE_CXX_STANDARD_LIBRARIES
    CMAKE_PREFIX_PATH CMAKE_PROGRAM_PATH CMAKE_FIND_ROOT_PATH
    CMAKE_CXX_FLAGS_INIT CMAKE_EXE_LINKER_FLAGS_INIT
    CMAKE_CXX_FLAGS CMAKE_EXE_LINKER_FLAGS
    CMAKE_STATIC_LINKER_FLAGS CMAKE_STATIC_LINKER_FLAGS_INIT)
  if(NOT "${${INJECTION}}" STREQUAL "")
    message(FATAL_ERROR
      "No supplied project or toolchain injection is admitted.")
  endif()
endforeach()

option(FLITZ_RAM_ENABLE_OWNED_BUFFER_WORKSPACE_DEV
  "Enable the separate portable app-owned workspace witness" OFF
)
option(FLITZ_RAM_OWNED_BUFFER_SANITIZERS
  "Use the separately admitted ASan/UBSan witness profile" OFF
)
option(FLITZ_RAM_ENABLE_VOLATILE_SPARSE_VOLUME_DEV
  "Enable the separate portable sparse logical-volume witnesses" OFF
)
option(FLITZ_RAM_ENABLE_REAL_MIXED128_DEV
  "Enable the separate portable fixed first-party mixed128 workload" OFF
)
option(FLITZ_RAM_ENABLE_REAL_MIXED1024_DEV
  "Enable the separate portable fixed first-party mixed1024 workload" OFF
)
option(FLITZ_RAM_ENABLE_REAL_MIXED128_DIRECT_DEV
  "Enable the separate portable fixed mixed128 occupied-page direct-read witness" OFF
)
option(FLITZ_RAM_ENABLE_REAL_MIXED1024_DIRECT_DEV
  "Enable the separate portable fixed mixed1024 occupied-page direct-read witness" OFF
)
if((FLITZ_RAM_ENABLE_REAL_MIXED128_DIRECT_DEV OR FLITZ_RAM_ENABLE_REAL_MIXED1024_DIRECT_DEV)
   AND NOT FLITZ_RAM_ENABLE_VOLATILE_SPARSE_VOLUME_DEV)
  message(FATAL_ERROR
    "Select the explicit standalone sparse volume option first.")
endif()
if(FLITZ_RAM_ENABLE_REAL_MIXED1024_DEV
   AND NOT FLITZ_RAM_ENABLE_VOLATILE_SPARSE_VOLUME_DEV)
  message(FATAL_ERROR
    "Select the explicit standalone sparse volume option first.")
endif()
if(FLITZ_RAM_ENABLE_REAL_MIXED128_DEV
   AND NOT FLITZ_RAM_ENABLE_VOLATILE_SPARSE_VOLUME_DEV)
  message(FATAL_ERROR
    "Select the explicit standalone sparse volume option first.")
endif()
if(FLITZ_RAM_ENABLE_VOLATILE_SPARSE_VOLUME_DEV
   AND NOT FLITZ_RAM_ENABLE_OWNED_BUFFER_WORKSPACE_DEV)
  message(FATAL_ERROR
    "Select the explicit standalone owned-buffer option first.")
endif()
option(FLITZ_RAM_ENABLE_RAW_SLOT_RECOVERY_DEV
  "Enable the separate portable digest-bound raw slot recovery witness" OFF
)
if(FLITZ_RAM_ENABLE_RAW_SLOT_RECOVERY_DEV
   AND NOT FLITZ_RAM_ENABLE_OWNED_BUFFER_WORKSPACE_DEV)
  message(FATAL_ERROR
    "Select the explicit standalone owned-buffer option first.")
endif()
if(NOT FLITZ_RAM_ENABLE_OWNED_BUFFER_WORKSPACE_DEV)
  project(FlitzRamOwnedBufferResearch LANGUAGES NONE)
  return()
endif()

# Explicit existing tool roles only. No fallback, auto-install or supplier
# lookup; the external launcher proves full same-image stock closure.
if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_GENERATOR STREQUAL "Ninja"
   OR NOT "${CMAKE_GENERATOR_PLATFORM}" STREQUAL ""
   OR NOT "${CMAKE_GENERATOR_TOOLSET}" STREQUAL ""
   OR NOT "${CMAKE_GENERATOR_INSTANCE}" STREQUAL "")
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

# Bind every exact role from the protected direct test's quote closure
# before language discovery and target registration.
function(owned_buffer_require_exact_role NAME EXTENT DIGEST)
  set(ROLE_PATH "${OWNED_BUFFER_REPO}/${NAME}")
  file(REAL_PATH "${ROLE_PATH}" ROLE_CANONICAL)
  if(NOT ROLE_CANONICAL STREQUAL ROLE_PATH
     OR IS_SYMLINK "${ROLE_PATH}"
     OR NOT EXISTS "${ROLE_PATH}"
     OR IS_DIRECTORY "${ROLE_PATH}")
    message(FATAL_ERROR "Exact ordinary app-owned source role required.")
  endif()
  file(SIZE "${ROLE_PATH}" ROLE_EXTENT)
  file(SHA256 "${ROLE_PATH}" ROLE_DIGEST)
  if(NOT ROLE_EXTENT EQUAL EXTENT OR NOT ROLE_DIGEST STREQUAL DIGEST)
    message(FATAL_ERROR "App-owned source changed; requalification required.")
  endif()
endfunction()
owned_buffer_require_exact_role(
  "include/flitz/commerce/store_entitlement_adapter_r0.hpp"
  21960
  "0294ae763e7a9f5c8fa025e4b13af6e938b4cf3bdfa4daa57d64acc63b93c654"
)
owned_buffer_require_exact_role(
  "include/flitz/commerce/store_entitlement_gate.hpp"
  9792
  "a277a302c9f098d17c30a29f9e0fe707131877703585a9814ee11ceb95547df4"
)
owned_buffer_require_exact_role(
  "include/flitz/commerce/store_product_operation_policy_r0.hpp"
  5667
  "44042a5a9f5c7e4bcde178c0f7800166476331f89c555f6dbf2b11e8d2790a4d"
)
owned_buffer_require_exact_role(
  "research/common_cpu_block/block_codec_v1.cpp"
  27906
  "c8a5ae8e77ea326d8fbf3b2270e1ca9cc3a4f4473634a8f5633ed457424e088f"
)
owned_buffer_require_exact_role(
  "research/common_cpu_block/block_codec_v1.hpp"
  3194
  "4f141e3f81a536f1ab9c6c5969e69758e8d1ac2bc55883c8608578b6fd771dbe"
)
owned_buffer_require_exact_role(
  "research/common_cpu_block/block_codec_v1_fast_nomatch.hpp"
  837
  "0426453b861402b385ca0fb3972e9e6c2b84d29890923a495c37c0a7bd51bdee"
)
owned_buffer_require_exact_role(
  "research/common_cpu_block/block_codec_v1_wire.hpp"
  9047
  "870c1c8ffda16a3132810133a09bc1bbe2fe3ea167637c98a5805dd4be3aa908"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/adaptive_context/adaptive_context_frame.hpp"
  11466
  "467eb3d021385715954c74b1a15427eb105045836ded53ef49e6c869bac44214"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/adaptive_context/adaptive_context_oracle.hpp"
  8623
  "3bd7c03ced28c426d79825a7c0524b01f21dafafa47c945238728f420feb48fa"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/adaptive_context/adaptive_context_reference.hpp"
  12733
  "50f78e3cb3cd75c565a781cab3207ef5433b2b7d672f05e6eb2c2fb6b7340e3b"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/adaptive_context/phrase_dependency_profile.hpp"
  1308
  "5add6c1f5de679dbb35c6751b99e6519162eac5ecc17c6c338f1f1a9d5e604e6"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/context_rank_frame.hpp"
  11003
  "60b9be936defadd2d1d7ee661ea2566c2d5a98881ca7d74c39fc14fe4badc18d"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/context_rank_frame_oracle.hpp"
  11312
  "11a83e720194730cdadcb663fbaab2a4d1a0126ffaab94787c63077f49e80575"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/context_rank_oracle.hpp"
  12302
  "a73e03dd90074ee96255c77852af45619d378ea64d17ec934ac9e1a99ab9d1c3"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/context_rank_reference.hpp"
  15402
  "b12de86c4eaccb9c9565152076715a7a15ab3f2e31d926319eba2366404ad5a2"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_jl_oracle.hpp"
  16867
  "f8c4de6038ecd04def57cae534dd03bf226981d128b78ba7fbd39062a7890627"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_jl_reference.hpp"
  16576
  "0a02a766ab47697089be0a8257287a8171c74a096cd7a6af5646e80bc815e6b2"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_jl_types.hpp"
  1579
  "2dd255743f43df0829cea98c5f6f7d8a72c53c4537b5059cd71f4072c3cd1c65"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_literal_frame.hpp"
  18753
  "150b662c71824f8af544997ab4b92112c220cb6f37c96ccecbc589609bc3d4d5"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_literal_frame_oracle.hpp"
  19065
  "1906b22e3c34689169e1af19bae66f89792ca60594aa744efbcc41844eadffc0"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_frame.hpp"
  16072
  "975b2d7e8d346ccd777a895a7ca09af1737a14b7f68871af45c23b3d8fb641eb"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_frame_oracle.hpp"
  15647
  "120e1a5268f1e3e64d852db0bc355f41ffd8a6e8c8b90819bc32fbc0d5bc0b7e"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_oracle.hpp"
  18893
  "c1838a4b1eb2a56ae37c7802cd6410f4c0c346be40aaa8a9534558f3c01e308a"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_residual_reference.hpp"
  18339
  "cf3a81814f4e09a87a4280496140b16541ecb1bdb034b8a36e050fb2ddf45423"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_frame.hpp"
  11826
  "85afb195a08e614ca8ddc85006812766903dfbaf899404fa783b71e49fee26ec"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_frame_oracle.hpp"
  11509
  "10352a4984b359c54a795e29a96dc165e082831e8b15e9854592fcf334469480"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_oracle.hpp"
  17566
  "7344c479f733d233decfe773fca762060b9bacb741f296e6c61cbee0d94bbc5e"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_schedule_reference.hpp"
  17894
  "45b95d0d02a15a779cf4e6d2a8dd38b846a0aafc6d07d5b127fd3fde71474e09"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_tail_frame.hpp"
  18646
  "fa8e60e1313a32b5970ae3d57400d16f0917765a618e73f838962af657504eeb"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_joint_tail_frame_oracle.hpp"
  17087
  "c06db97dcbfdaf3d1bdfbba8be804112e042c190ee6ff06e150ccc27dd5733ab"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_jt_oracle.hpp"
  13366
  "36993df8a686b4aea41e0b28083de69997fe33bc1871a21825acd5937b8c7575"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_jt_reference.hpp"
  14102
  "64a8bf7bdb47c9cd4c6726b72aa2fb0e967b275242d5234b7a0e1676db40be45"
)
owned_buffer_require_exact_role(
  "research/decimal_lane/context_rank/cr_jt_types.hpp"
  2258
  "0ba6b7b001d4ff8b79fe9fdb742ff551c9761a977a12d5285eaea7d72e3bdff9"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/common_block_store/block_store_v1.cpp"
  26405
  "cbd3413402d8455a046ad777798c077274b97dcec3837be405ee25411735a85e"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/common_block_store/block_store_v1.hpp"
  7071
  "dfbd1eb7ea3f054351a4a3dafd7952d94d96c85fd6accfa8d30bb8a66dc3cf0d"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/common_block_store/pressure_store_v1.cpp"
  27728
  "70150a09ef77a769db65eb1d00b7c3ab15ab4e9cf79cce9a0362bbb751ba2ec7"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/common_block_store/pressure_store_v1.hpp"
  9070
  "c59026b72f788123516a7b55d766465bf1a297935a359f856a21e5f37427b55f"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/common_block_store/win32_pressure_session_v1.hpp"
  4358
  "76f6180517681705347df31a9afa3938dea9848d36a6688fcf61007df09a2889"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/owned_buffer_workspace_v1.hpp"
  25211
  "646f3b25832b6d2b31dbba2b39054714392c98c890d79454e84a8130d70f308e"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/owned_buffer_workspace_v1_tests.cpp"
  54385
  "8774ee0e4aac358d210cc745c1a845205b36aebb85392069bd54677dd5c4f31d"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/owned_buffer_workspace_ledger_prefix_tests.cpp"
  55224
  "2aed32e3c2ca45d92905f129bfdb4fa6f39f7afe179003a0957c0aaed55adbd7"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/owned_workspace_app_v1.hpp"
  15128
  "72a7dc81591ccf04c3b8fa9e6a8ac971ea5bc54e54b209d260da405efc99a3c7"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/owned_workspace_app_v1_tests.cpp"
  23760
  "61305e1e8bf9194b82cd7a8e99d5e98f402dc2346f24c290f1ebdb196cc17ad3"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp"
  22230
  "cf21ef973b481e3ff59ebf24a4a97cfc4a92f23048836ea511fb22c6e8df673b"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp"
  4031
  "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/owned_clean_phrase/owned_wire_primitives.hpp"
  2199
  "9e2cb1dde3919306bb7dedcd53ff7d7bc8517b92964607aead5f2224a94e77e9"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/pressure_workspace_v1.cpp"
  26925
  "193dad5eb32161682da4f2e91a3a4fcdff3b3544ca555deb199d56a2b027c39c"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/pressure_workspace_v1.hpp"
  4802
  "f11ab032b91ab1e56e952696440743ae39fec6d2d4c82aedacf7e7842e0afad2"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/pressure_workspace_worker_v1_detail.hpp"
  19378
  "e6c9188f91f594fa208e3d83d201d8d7540cf7b597f1a1f42a4469d83ac618bf"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/private_workspace_command_v1.cpp"
  5507
  "34b1244cfc3d775a71a64f1e2cdc6fdb69460369d13a315320e13dda83a2112e"
)
owned_buffer_require_exact_role(
  "research/private_app_cpu/private_workspace_command_v1.hpp"
  2377
  "cd96ab006274266382400c915b935af23a96eb1cb8ac3c9c195b0bfe2ae5292f"
)

# The existing store probe is additionally required only by the explicit raw recovery probe.
if(FLITZ_RAM_ENABLE_RAW_SLOT_RECOVERY_DEV AND NOT FLITZ_RAM_ENABLE_VOLATILE_SPARSE_VOLUME_DEV)
  owned_buffer_require_exact_role(
    "research/private_app_cpu/common_block_store/block_store_v1_test_probe.hpp"
    752
    "106770c15115a0ce281aa5caa25b9ad6e1f6c776045972a2120eb734cbe7a690"
  )
endif()

# Extra exact roles only for the independently enabled sparse witnesses.
if(FLITZ_RAM_ENABLE_VOLATILE_SPARSE_VOLUME_DEV)
  owned_buffer_require_exact_role(
    "research/private_app_cpu/common_block_store/batch_read_v1_test_probe.hpp"
    1015
    "2d1cad942e9707634b863080a6544a277d9d70d79b6aabbd816cb55c0be03d5d"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/common_block_store/block_store_v1_test_probe.hpp"
    752
    "106770c15115a0ce281aa5caa25b9ad6e1f6c776045972a2120eb734cbe7a690"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/volatile_sparse_volume_r0.hpp"
    12571
    "ba8f6f3df12dc5cb43c2f8a60aec2857d0f1cc2b09d55a44a5a4debb5153c518"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/volatile_sparse_volume_common_helpers_r0.hpp"
    22383
    "4546bc4086741af096292dd3f249a934a9a371b0987feb3c219e5f1f21402dd2"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/volatile_sparse_volume_r0_tests.cpp"
    117776
    "3e1ce3783c628413a521012f2d8e82655863d405dd69f6c0f7e3bdb008fedc10"
  )
  # The additive frozen fake cancellation tests instantiate both existing
  # sparse volume templates; the direct production default stays separate.
  owned_buffer_require_exact_role(
    "research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp"
    16579
    "bc4df8f20e70d2f1d25c0cc35c0870e85626dd29c37d615eec7690116be81163"
  )
endif()

# Extra exact roles only for the independently enabled fixed mixed workload.
# No supplied interpreter discovery, installation or default runtime dependency.
if(FLITZ_RAM_ENABLE_REAL_MIXED128_DEV OR FLITZ_RAM_ENABLE_REAL_MIXED128_DIRECT_DEV)
  set(FLITZ_RAM_MIXED128_PYTHON "" CACHE FILEPATH
      "Explicit independently admitted exact CPython 3.12.16 or system CPython 3.13.5 at /usr/bin/python3.13")
  if(NOT IS_ABSOLUTE "${FLITZ_RAM_MIXED128_PYTHON}")
    message(FATAL_ERROR "Explicit absolute admitted interpreter required.")
  endif()
  file(REAL_PATH "${FLITZ_RAM_MIXED128_PYTHON}" ROLE_CANONICAL)
  if(NOT ROLE_CANONICAL STREQUAL FLITZ_RAM_MIXED128_PYTHON
     OR IS_SYMLINK "${FLITZ_RAM_MIXED128_PYTHON}"
     OR NOT EXISTS "${FLITZ_RAM_MIXED128_PYTHON}"
     OR IS_DIRECTORY "${FLITZ_RAM_MIXED128_PYTHON}")
    message(FATAL_ERROR "Exact canonical ordinary interpreter required.")
  endif()
endif()
if(FLITZ_RAM_ENABLE_REAL_MIXED1024_DEV OR FLITZ_RAM_ENABLE_REAL_MIXED1024_DIRECT_DEV)
  set(FLITZ_RAM_MIXED1024_PYTHON "" CACHE FILEPATH
      "Explicit independently admitted exact CPython 3.12.16 or system CPython 3.13.5 at /usr/bin/python3.13")
  if(NOT IS_ABSOLUTE "${FLITZ_RAM_MIXED1024_PYTHON}")
    message(FATAL_ERROR "Explicit absolute admitted interpreter required.")
  endif()
  file(REAL_PATH "${FLITZ_RAM_MIXED1024_PYTHON}" ROLE_CANONICAL)
  if(NOT ROLE_CANONICAL STREQUAL FLITZ_RAM_MIXED1024_PYTHON
     OR IS_SYMLINK "${FLITZ_RAM_MIXED1024_PYTHON}"
     OR NOT EXISTS "${FLITZ_RAM_MIXED1024_PYTHON}"
     OR IS_DIRECTORY "${FLITZ_RAM_MIXED1024_PYTHON}")
    message(FATAL_ERROR "Exact canonical ordinary interpreter required.")
  endif()
endif()

if(FLITZ_RAM_ENABLE_REAL_MIXED128_DEV OR FLITZ_RAM_ENABLE_REAL_MIXED1024_DEV
   OR FLITZ_RAM_ENABLE_REAL_MIXED128_DIRECT_DEV OR FLITZ_RAM_ENABLE_REAL_MIXED1024_DIRECT_DEV)
  owned_buffer_require_exact_role(
    "research/private_app_cpu/real_mixed_sparse_workload_common_r0.hpp"
    29874
    "ffe46d0e33740354c80ca3cfa1b4c3d7148e3fccdcf3360a98fd764f514c94d5"
  )
  owned_buffer_require_exact_role(
    "research/common_cpu_block/block_codec_v1_exact_rank_candidate.cpp"
    5944
    "aa2ad57fe4e4a35520cf18e6e4756b81b1cc517154d884be150188606bd7155b"
  )
  owned_buffer_require_exact_role(
    "research/common_cpu_block/owned_paid_record_lane_v1.cpp"
    18386
    "22a1a1814013e701f29a4e7c1b618f940641b86dfb93ec083df8666a539efc76"
  )
  owned_buffer_require_exact_role(
    "research/common_cpu_block/owned_stable_radix_graph.hpp"
    5317
    "bff82b6787c815b8e097b423dcf997d304653490cca590d0f400bc5aeacfdd0a"
  )
  owned_buffer_require_exact_role(
    "research/common_cpu_block/owned_stable_radix_predecessor.hpp"
    8288
    "cb4f02b55e9cf9c4e6a88be9629e2634ddb11e3a2297ff1b56ae14e6b86f7677"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.cpp"
    15360
    "c61ddefc8e6a298f94055176f76c397eb4874b1b87dcc9a926a036a8cad0fe6f"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/common_block_store/snapshot_manifest_v1.cpp"
    20050
    "7557f0531bfa6c914f107391e8eb4a4f152bd3930ba82398a368fe3a898b95a3"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/common_block_store/win32_pressure_sample_model.hpp"
    8520
    "6f76a4e6d79c21f6fa4f0a8133a17874ffa299020ac1b1771969cc24eb4af038"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/common_block_store/win32_pressure_session_v1.cpp"
    11104
    "42fe0c7f6689801a5853e89fbe2010128a18ffc819e545aab75538b6a2b31a82"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/owned_buffer_standalone/mixed128_historical_CMakeLists.txt"
    20487
    "d6f99e34475686feb2573523580e25d1cb98badb427512426c5748b9459b5a5a"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/owned_buffer_standalone/mixed128_historical_README.txt"
    7114
    "342b6962e8248677c7de09eff9819015c6b6c111863e78ec1d371dc2d7e4dd0c"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py"
    69112
    "710f30c452c23516a2b2e503aafe3d1611b4776c1a58eaf48f4e97789b19af96"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan.hpp"
    13530
    "a0d2b2c89f465689cebf50625d20c14e1e0d1bbb7545f50f464504b6326a1522"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/owned_clean_phrase/owned_suffix_proof.hpp"
    10515
    "7613f1265bdb6021153e806e7f489ea5808344b8b18a28b6afacbfc9633ebcd4"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/owned_dataset_file_bridge.hpp"
    34926
    "4e1f332d25d742819d90985b67358687cdcc4d567122c7cf0066b011970c0ee5"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/owned_dataset_session.hpp"
    27270
    "083bfddff142e2712f5c05f01728323ae28987ab6e747e4a64ab425fa446d6d7"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/owned_v2_geometry/owned_v2_record.hpp"
    10466
    "a7f3bf14e9f4a74dbe566864be4ad6574391205fa82c0ee581b17f00286e4fa0"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/owned_v3_dataset/owned_v3_dataset_api.cpp"
    27700
    "d948c57e8c0b8be78523ce378f82bfc22253694928d811c4c9964f895e77669d"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/owned_v3_dataset/owned_v3_dataset_api.hpp"
    4777
    "7117d6058a79f5b64b6012ec3896f042d69d3bdb90d3c5af011e222f6b7dfcae"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/owned_workspace_app_win32.cpp"
    2649
    "5657b3b7f28f1db5493f4e8610d014dac1db45da4b1cfd4e25a1f05fce5ea452"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/pressure_workspace_gui_mailbox_v1.hpp"
    15371
    "20ca34a2bdd694a3d3939a364b58c028bf44c45b40246ad84c520263604eb0bb"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/pressure_workspace_gui_native_shaped_ops_v1.hpp"
    19312
    "7c89e4b2a7eed2e6e4e3f0cf99a62f626eefe6265912f78d6428a3a427b7700f"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/private_workspace_v1.cpp"
    12418
    "21274cb8d4a34ce9140c320f2f294188a5ecfdb754f7e6e860275a2482a7a8da"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/private_workspace_v1_cli.cpp"
    4982
    "60fd08777075b60d61db6567b701a24edf9b01fb0be0b901ef8e80e21d882fec"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp"
    282
    "768596950fd06eef9149cd2ea11f3d4b16ead7994f05814f16369377ca930ec1"
  )
  if(FLITZ_RAM_ENABLE_REAL_MIXED1024_DEV OR FLITZ_RAM_ENABLE_REAL_MIXED1024_DIRECT_DEV)
    owned_buffer_require_exact_role(
      "research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp"
      283
      "a8861dd1ec8526fd4ec5e0e4f5aed290077d58e151b2b66e6a695a3cf6333a7f"
    )
  endif()
endif()

if(FLITZ_RAM_ENABLE_REAL_MIXED128_DIRECT_DEV OR FLITZ_RAM_ENABLE_REAL_MIXED1024_DIRECT_DEV)
  owned_buffer_require_exact_role(
    "research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp"
    16579
    "bc4df8f20e70d2f1d25c0cc35c0870e85626dd29c37d615eec7690116be81163"
  )
  owned_buffer_require_exact_role(
    "research/private_app_cpu/sparse_direct_read_r0_typed_controls.cpp"
    19267
    "c25f9b20d1fdac59b78928af9406a3fb3f5352cdfb7a11a4f232683758a8f3c7"
  )
endif()

project(FlitzRamOwnedBufferResearch LANGUAGES NONE)
enable_language(CXX)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux"
   OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
   OR NOT CMAKE_CXX_COMPILER_VERSION VERSION_EQUAL "14.2.0"
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$"
   OR CMAKE_CROSSCOMPILING OR CMAKE_CONFIGURATION_TYPES
   OR NOT CMAKE_BUILD_TYPE STREQUAL ""
   OR NOT CMAKE_CXX_FLAGS STREQUAL ""
   OR NOT CMAKE_EXE_LINKER_FLAGS STREQUAL ""
   OR CMAKE_INTERPROCEDURAL_OPTIMIZATION)
  message(FATAL_ERROR "Select separate exact x64 GNU/Linux research tools.")
endif()

set(OWNED_BUFFER_APP "${OWNED_BUFFER_REPO}/research/private_app_cpu")
set(OWNED_BUFFER_STORE "${OWNED_BUFFER_APP}/common_block_store")

# Five identical maintained implementation TUs are compiled once per exact
# research profile. The three independent contract entrypoints do not link a
# shipping or legacy target, and never mix strict and sanitizer artifacts.
add_library(
  flitz_ram_owned_buffer_workspace_objects OBJECT
  "${OWNED_BUFFER_REPO}/research/common_cpu_block/block_codec_v1.cpp"
  "${OWNED_BUFFER_STORE}/block_store_v1.cpp"
  "${OWNED_BUFFER_STORE}/pressure_store_v1.cpp"
  "${OWNED_BUFFER_APP}/private_workspace_command_v1.cpp"
  "${OWNED_BUFFER_APP}/pressure_workspace_v1.cpp"
)
add_executable(
  flitz_ram_owned_buffer_workspace_contract
  "${OWNED_BUFFER_APP}/owned_buffer_workspace_v1_tests.cpp"
  $<TARGET_OBJECTS:flitz_ram_owned_buffer_workspace_objects>
)
add_executable(
  flitz_ram_owned_buffer_ledger_prefix_contract
  "${OWNED_BUFFER_APP}/owned_buffer_workspace_ledger_prefix_tests.cpp"
  $<TARGET_OBJECTS:flitz_ram_owned_buffer_workspace_objects>
)
add_executable(
  flitz_ram_owned_workspace_app_contract
  "${OWNED_BUFFER_APP}/owned_workspace_app_v1_tests.cpp"
  $<TARGET_OBJECTS:flitz_ram_owned_buffer_workspace_objects>
)
foreach(TARGET_NAME IN ITEMS
    flitz_ram_owned_buffer_workspace_objects
    flitz_ram_owned_buffer_workspace_contract
    flitz_ram_owned_buffer_ledger_prefix_contract
    flitz_ram_owned_workspace_app_contract)
  target_include_directories(
    ${TARGET_NAME} PRIVATE
    "${OWNED_BUFFER_REPO}/research/decimal_lane/context_rank"
    "${OWNED_BUFFER_REPO}/research/decimal_lane/adaptive_context"
    "${OWNED_BUFFER_REPO}/research/private_app_cpu/owned_clean_phrase"
  )
  target_compile_features(${TARGET_NAME} PRIVATE cxx_std_20)
  target_compile_definitions(
    ${TARGET_NAME} PRIVATE FLITZ_RAM_CLEAN_PHRASE_PROFILE=1
  )
  set_target_properties(
    ${TARGET_NAME} PROPERTIES CXX_EXTENSIONS OFF
    INTERPROCEDURAL_OPTIMIZATION OFF
  )
  target_compile_options(
    ${TARGET_NAME} PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
    -Werror -fno-lto -pthread
  )
  if(FLITZ_RAM_OWNED_BUFFER_SANITIZERS)
    target_compile_options(
      ${TARGET_NAME} PRIVATE
      -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
      -fno-omit-frame-pointer -fno-pie
    )
  else()
    target_compile_options(${TARGET_NAME} PRIVATE -O2)
  endif()
endforeach()

enable_testing()
foreach(CONTRACT_NAME IN ITEMS
    flitz_ram_owned_buffer_workspace_contract
    flitz_ram_owned_buffer_ledger_prefix_contract
    flitz_ram_owned_workspace_app_contract)
  target_link_options(${CONTRACT_NAME} PRIVATE -fno-lto -pthread)
  if(FLITZ_RAM_OWNED_BUFFER_SANITIZERS)
    target_link_options(
      ${CONTRACT_NAME} PRIVATE
      -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
    )
  endif()
  add_test(NAME ${CONTRACT_NAME} COMMAND $<TARGET_FILE:${CONTRACT_NAME}>)
  set_tests_properties(${CONTRACT_NAME} PROPERTIES TIMEOUT 600)
endforeach()

# The raw-slot recovery test is a separate opt-in facade contract. The normal
# test shares the unmodified five implementation objects; the store fault
# probe uses its own six TUs and never changes the ordinary object library.
if(FLITZ_RAM_ENABLE_RAW_SLOT_RECOVERY_DEV)
  add_executable(
    flitz_ram_raw_slot_recovery_contract
    "${OWNED_BUFFER_APP}/owned_buffer_workspace_v1_tests.cpp"
    $<TARGET_OBJECTS:flitz_ram_owned_buffer_workspace_objects>
  )
  add_executable(
    flitz_ram_raw_slot_recovery_probe_contract
    "${OWNED_BUFFER_REPO}/research/common_cpu_block/block_codec_v1.cpp"
    "${OWNED_BUFFER_STORE}/block_store_v1.cpp"
    "${OWNED_BUFFER_STORE}/pressure_store_v1.cpp"
    "${OWNED_BUFFER_APP}/private_workspace_command_v1.cpp"
    "${OWNED_BUFFER_APP}/pressure_workspace_v1.cpp"
    "${OWNED_BUFFER_APP}/owned_buffer_workspace_v1_tests.cpp"
  )
  foreach(RECOVERY_TARGET IN ITEMS
      flitz_ram_raw_slot_recovery_contract
      flitz_ram_raw_slot_recovery_probe_contract)
    target_include_directories(
      ${RECOVERY_TARGET} PRIVATE
      "${OWNED_BUFFER_REPO}/research/decimal_lane/context_rank"
      "${OWNED_BUFFER_REPO}/research/decimal_lane/adaptive_context"
      "${OWNED_BUFFER_REPO}/research/private_app_cpu/owned_clean_phrase"
    )
    target_compile_features(${RECOVERY_TARGET} PRIVATE cxx_std_20)
    target_compile_definitions(
      ${RECOVERY_TARGET} PRIVATE FLITZ_RAM_CLEAN_PHRASE_PROFILE=1
      FLITZ_RAM_RAW_SLOT_RECOVERY_DEV=1
    )
    if(RECOVERY_TARGET STREQUAL "flitz_ram_raw_slot_recovery_probe_contract")
      target_compile_definitions(
        ${RECOVERY_TARGET} PRIVATE FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1
      )
    endif()
    set_target_properties(${RECOVERY_TARGET} PROPERTIES CXX_EXTENSIONS OFF
      INTERPROCEDURAL_OPTIMIZATION OFF
    )
    target_compile_options(
      ${RECOVERY_TARGET} PRIVATE
      -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
      -Werror -fno-lto -pthread
    )
    target_link_options(${RECOVERY_TARGET} PRIVATE -fno-lto -pthread)
    if(FLITZ_RAM_OWNED_BUFFER_SANITIZERS)
      target_compile_options(
        ${RECOVERY_TARGET} PRIVATE
        -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
        -fno-omit-frame-pointer -fno-pie
      )
      target_link_options(
        ${RECOVERY_TARGET} PRIVATE
        -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
      )
    else()
      target_compile_options(${RECOVERY_TARGET} PRIVATE -O2)
    endif()
    add_test(NAME ${RECOVERY_TARGET} COMMAND $<TARGET_FILE:${RECOVERY_TARGET}>)
    set_tests_properties(${RECOVERY_TARGET} PROPERTIES TIMEOUT 600 RUN_SERIAL TRUE)
  endforeach()
endif()

# The sparse logical-volume witness shares only source bodies. Build each
# four-TU contract independently; the private probe macros never affect the
# prior object library or executables.
if(FLITZ_RAM_ENABLE_VOLATILE_SPARSE_VOLUME_DEV)
  foreach(VOLUME_TARGET IN ITEMS
      flitz_ram_volatile_sparse_volume_contract
      flitz_ram_volatile_sparse_volume_probe_contract)
    add_executable(
      ${VOLUME_TARGET}
      "${OWNED_BUFFER_REPO}/research/common_cpu_block/block_codec_v1.cpp"
      "${OWNED_BUFFER_STORE}/block_store_v1.cpp"
      "${OWNED_BUFFER_STORE}/pressure_store_v1.cpp"
      "${OWNED_BUFFER_APP}/volatile_sparse_volume_r0_tests.cpp"
    )
    target_include_directories(
      ${VOLUME_TARGET} PRIVATE
      "${OWNED_BUFFER_REPO}/research/decimal_lane/context_rank"
      "${OWNED_BUFFER_REPO}/research/decimal_lane/adaptive_context"
      "${OWNED_BUFFER_REPO}/research/private_app_cpu/owned_clean_phrase"
    )
    target_compile_features(${VOLUME_TARGET} PRIVATE cxx_std_20)
    target_compile_definitions(
      ${VOLUME_TARGET} PRIVATE
      FLITZ_RAM_CLEAN_PHRASE_PROFILE=1
      FLITZ_PRIVATE_V1_VOLUME_TEST_PROBE=1
    )
    if(VOLUME_TARGET STREQUAL "flitz_ram_volatile_sparse_volume_probe_contract")
      target_compile_definitions(
        ${VOLUME_TARGET} PRIVATE
        FLITZ_PRIVATE_V1_STORE_TEST_PROBE=1
        FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE=1
      )
    endif()
    set_target_properties(
      ${VOLUME_TARGET} PROPERTIES CXX_EXTENSIONS OFF
      INTERPROCEDURAL_OPTIMIZATION OFF
    )
    target_compile_options(
      ${VOLUME_TARGET} PRIVATE
      -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
      -Werror -fno-lto -pthread
    )
    target_link_options(${VOLUME_TARGET} PRIVATE -fno-lto -pthread)
    if(FLITZ_RAM_OWNED_BUFFER_SANITIZERS)
      target_compile_options(
        ${VOLUME_TARGET} PRIVATE
        -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
        -fno-omit-frame-pointer -fno-pie
      )
      target_link_options(
        ${VOLUME_TARGET} PRIVATE
        -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
      )
    else()
      target_compile_options(${VOLUME_TARGET} PRIVATE -O2)
    endif()
    add_test(NAME ${VOLUME_TARGET} COMMAND $<TARGET_FILE:${VOLUME_TARGET}>)
    set_tests_properties(${VOLUME_TARGET} PROPERTIES TIMEOUT 900 RUN_SERIAL TRUE)
  endforeach()
endif()

# Exact production-no-probe maintained sparse owner and test-only fixture setup.
if(FLITZ_RAM_ENABLE_REAL_MIXED128_DEV)
  set(MIXED_TARGET flitz_ram_real_mixed128_contract)
  add_executable(
    ${MIXED_TARGET}
    "${OWNED_BUFFER_REPO}/research/common_cpu_block/block_codec_v1.cpp"
    "${OWNED_BUFFER_STORE}/block_store_v1.cpp"
    "${OWNED_BUFFER_STORE}/pressure_store_v1.cpp"
    "${OWNED_BUFFER_APP}/real_mixed128_sparse_workload_reconstitution_r1_test.cpp"
  )
  target_include_directories(
    ${MIXED_TARGET} PRIVATE
    "${OWNED_BUFFER_REPO}/research/decimal_lane/context_rank"
    "${OWNED_BUFFER_REPO}/research/decimal_lane/adaptive_context"
    "${OWNED_BUFFER_REPO}/research/private_app_cpu/owned_clean_phrase"
  )
  target_compile_features(${MIXED_TARGET} PRIVATE cxx_std_20)
  target_compile_definitions(
    ${MIXED_TARGET} PRIVATE FLITZ_RAM_CLEAN_PHRASE_PROFILE=1
  )
  set_target_properties(${MIXED_TARGET} PROPERTIES CXX_EXTENSIONS OFF
    INTERPROCEDURAL_OPTIMIZATION OFF
  )
  target_compile_options(
    ${MIXED_TARGET} PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
    -Werror -fno-lto -pthread
  )
  target_link_options(${MIXED_TARGET} PRIVATE -fno-lto -pthread)
  if(FLITZ_RAM_OWNED_BUFFER_SANITIZERS)
    target_compile_options(
      ${MIXED_TARGET} PRIVATE
      -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
      -fno-omit-frame-pointer -fno-pie
    )
    target_link_options(
      ${MIXED_TARGET} PRIVATE
      -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
    )
  else()
    target_compile_options(${MIXED_TARGET} PRIVATE -O2)
  endif()
  add_test(NAME flitz_ram_real_mixed128_prepare
    COMMAND "${FLITZ_RAM_MIXED128_PYTHON}" -I -S -B
      "${OWNED_BUFFER_SOURCE}/prepare_mixed128_fixture.py"
      "${OWNED_BUFFER_REPO}" "${OWNED_BUFFER_BINARY}"
  )
  set_tests_properties(flitz_ram_real_mixed128_prepare PROPERTIES
    FIXTURES_SETUP flitz_ram_mixed128_input TIMEOUT 60 RUN_SERIAL TRUE
  )
  add_test(NAME ${MIXED_TARGET} COMMAND $<TARGET_FILE:${MIXED_TARGET}>
    WORKING_DIRECTORY "${OWNED_BUFFER_BINARY}/mixed128-fixture"
  )
  set_tests_properties(${MIXED_TARGET} PROPERTIES
    FIXTURES_REQUIRED flitz_ram_mixed128_input TIMEOUT 2400 RUN_SERIAL TRUE
  )
endif()

# Separate full fixed workload, same source closure, explicit opt-in only.
if(FLITZ_RAM_ENABLE_REAL_MIXED1024_DEV)
  set(MIXED1024_TARGET flitz_ram_real_mixed1024_contract)
  add_executable(
    ${MIXED1024_TARGET}
    "${OWNED_BUFFER_REPO}/research/common_cpu_block/block_codec_v1.cpp"
    "${OWNED_BUFFER_STORE}/block_store_v1.cpp"
    "${OWNED_BUFFER_STORE}/pressure_store_v1.cpp"
    "${OWNED_BUFFER_APP}/real_mixed1024_sparse_workload_r0_test.cpp"
  )
  target_include_directories(
    ${MIXED1024_TARGET} PRIVATE
    "${OWNED_BUFFER_REPO}/research/decimal_lane/context_rank"
    "${OWNED_BUFFER_REPO}/research/decimal_lane/adaptive_context"
    "${OWNED_BUFFER_REPO}/research/private_app_cpu/owned_clean_phrase"
  )
  target_compile_features(${MIXED1024_TARGET} PRIVATE cxx_std_20)
  target_compile_definitions(
    ${MIXED1024_TARGET} PRIVATE FLITZ_RAM_CLEAN_PHRASE_PROFILE=1
  )
  set_target_properties(${MIXED1024_TARGET} PROPERTIES CXX_EXTENSIONS OFF
    INTERPROCEDURAL_OPTIMIZATION OFF
  )
  target_compile_options(
    ${MIXED1024_TARGET} PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
    -Werror -fno-lto -pthread
  )
  target_link_options(${MIXED1024_TARGET} PRIVATE -fno-lto -pthread)
  if(FLITZ_RAM_OWNED_BUFFER_SANITIZERS)
    target_compile_options(
      ${MIXED1024_TARGET} PRIVATE
      -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
      -fno-omit-frame-pointer -fno-pie
    )
    target_link_options(
      ${MIXED1024_TARGET} PRIVATE
      -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
    )
  else()
    target_compile_options(${MIXED1024_TARGET} PRIVATE -O2)
  endif()
  add_test(NAME flitz_ram_real_mixed1024_prepare
    COMMAND "${FLITZ_RAM_MIXED1024_PYTHON}" -I -S -B
      "${OWNED_BUFFER_SOURCE}/prepare_mixed128_fixture.py"
      "${OWNED_BUFFER_REPO}" "${OWNED_BUFFER_BINARY}" --full1024
  )
  set_tests_properties(flitz_ram_real_mixed1024_prepare PROPERTIES
    FIXTURES_SETUP flitz_ram_mixed1024_input TIMEOUT 120 RUN_SERIAL TRUE
  )
  add_test(NAME ${MIXED1024_TARGET} COMMAND $<TARGET_FILE:${MIXED1024_TARGET}>
    WORKING_DIRECTORY "${OWNED_BUFFER_BINARY}/mixed1024-fixture"
  )
  set_tests_properties(${MIXED1024_TARGET} PROPERTIES
    FIXTURES_REQUIRED flitz_ram_mixed1024_input TIMEOUT 7200 RUN_SERIAL TRUE
  )
endif()

# Direct-read research witnesses share only the fixed workload test source
# bodies. The old workload targets above never receive the direct selector.
# The separate typed witness links the same three no-probe core units because
# its pure pressure-plan calls are out of line.
if(FLITZ_RAM_ENABLE_REAL_MIXED128_DIRECT_DEV OR FLITZ_RAM_ENABLE_REAL_MIXED1024_DIRECT_DEV)
  set(DIRECT_TARGETS flitz_ram_sparse_direct_typed_controls)
  add_executable(
    flitz_ram_sparse_direct_typed_controls
    "${OWNED_BUFFER_REPO}/research/common_cpu_block/block_codec_v1.cpp"
    "${OWNED_BUFFER_STORE}/block_store_v1.cpp"
    "${OWNED_BUFFER_STORE}/pressure_store_v1.cpp"
    "${OWNED_BUFFER_APP}/sparse_direct_read_r0_typed_controls.cpp"
  )
  add_test(NAME flitz_ram_sparse_direct_typed_controls
    COMMAND $<TARGET_FILE:flitz_ram_sparse_direct_typed_controls>
  )
  set_tests_properties(flitz_ram_sparse_direct_typed_controls PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
  if(FLITZ_RAM_ENABLE_REAL_MIXED128_DIRECT_DEV)
    list(APPEND DIRECT_TARGETS flitz_ram_real_mixed128_direct_contract)
    add_executable(
      flitz_ram_real_mixed128_direct_contract
      "${OWNED_BUFFER_REPO}/research/common_cpu_block/block_codec_v1.cpp"
      "${OWNED_BUFFER_STORE}/block_store_v1.cpp"
      "${OWNED_BUFFER_STORE}/pressure_store_v1.cpp"
      "${OWNED_BUFFER_APP}/real_mixed128_sparse_workload_reconstitution_r1_test.cpp"
    )
    target_compile_definitions(
      flitz_ram_real_mixed128_direct_contract PRIVATE FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD=1
    )
    add_test(NAME flitz_ram_real_mixed128_direct_prepare
      COMMAND "${FLITZ_RAM_MIXED128_PYTHON}" -I -S -B
        "${OWNED_BUFFER_SOURCE}/prepare_mixed128_fixture.py"
        "${OWNED_BUFFER_REPO}" "${OWNED_BUFFER_BINARY}" --direct128
    )
    set_tests_properties(flitz_ram_real_mixed128_direct_prepare PROPERTIES
      FIXTURES_SETUP flitz_ram_mixed128_direct_input TIMEOUT 60 RUN_SERIAL TRUE
    )
    add_test(NAME flitz_ram_real_mixed128_direct_contract COMMAND $<TARGET_FILE:flitz_ram_real_mixed128_direct_contract>
      WORKING_DIRECTORY "${OWNED_BUFFER_BINARY}/mixed128-direct-fixture"
    )
    set_tests_properties(flitz_ram_real_mixed128_direct_contract PROPERTIES
      FIXTURES_REQUIRED flitz_ram_mixed128_direct_input TIMEOUT 2400 RUN_SERIAL TRUE
    )
  endif()
  if(FLITZ_RAM_ENABLE_REAL_MIXED1024_DIRECT_DEV)
    list(APPEND DIRECT_TARGETS flitz_ram_real_mixed1024_direct_contract)
    add_executable(
      flitz_ram_real_mixed1024_direct_contract
      "${OWNED_BUFFER_REPO}/research/common_cpu_block/block_codec_v1.cpp"
      "${OWNED_BUFFER_STORE}/block_store_v1.cpp"
      "${OWNED_BUFFER_STORE}/pressure_store_v1.cpp"
      "${OWNED_BUFFER_APP}/real_mixed1024_sparse_workload_r0_test.cpp"
    )
    target_compile_definitions(
      flitz_ram_real_mixed1024_direct_contract PRIVATE FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD=1
    )
    add_test(NAME flitz_ram_real_mixed1024_direct_prepare
      COMMAND "${FLITZ_RAM_MIXED1024_PYTHON}" -I -S -B
        "${OWNED_BUFFER_SOURCE}/prepare_mixed128_fixture.py"
        "${OWNED_BUFFER_REPO}" "${OWNED_BUFFER_BINARY}" --direct1024
    )
    set_tests_properties(flitz_ram_real_mixed1024_direct_prepare PROPERTIES
      FIXTURES_SETUP flitz_ram_mixed1024_direct_input TIMEOUT 120 RUN_SERIAL TRUE
    )
    add_test(NAME flitz_ram_real_mixed1024_direct_contract COMMAND $<TARGET_FILE:flitz_ram_real_mixed1024_direct_contract>
      WORKING_DIRECTORY "${OWNED_BUFFER_BINARY}/mixed1024-direct-fixture"
    )
    set_tests_properties(flitz_ram_real_mixed1024_direct_contract PROPERTIES
      FIXTURES_REQUIRED flitz_ram_mixed1024_direct_input TIMEOUT 7200 RUN_SERIAL TRUE
    )
  endif()
  foreach(DIRECT_TARGET IN LISTS DIRECT_TARGETS)
    target_include_directories(
      ${DIRECT_TARGET} PRIVATE
      "${OWNED_BUFFER_REPO}/research/decimal_lane/context_rank"
      "${OWNED_BUFFER_REPO}/research/decimal_lane/adaptive_context"
      "${OWNED_BUFFER_REPO}/research/private_app_cpu/owned_clean_phrase"
    )
    target_compile_features(${DIRECT_TARGET} PRIVATE cxx_std_20)
    target_compile_definitions(
      ${DIRECT_TARGET} PRIVATE FLITZ_RAM_CLEAN_PHRASE_PROFILE=1
    )
    set_target_properties(${DIRECT_TARGET} PROPERTIES CXX_EXTENSIONS OFF
      INTERPROCEDURAL_OPTIMIZATION OFF
    )
    target_compile_options(
      ${DIRECT_TARGET} PRIVATE
      -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
      -Werror -fno-lto -pthread
    )
    target_link_options(${DIRECT_TARGET} PRIVATE -fno-lto -pthread)
    if(FLITZ_RAM_OWNED_BUFFER_SANITIZERS)
      target_compile_options(
        ${DIRECT_TARGET} PRIVATE
        -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
        -fno-omit-frame-pointer -fno-pie
      )
      target_link_options(
        ${DIRECT_TARGET} PRIVATE
        -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie
      )
    else()
      target_compile_options(${DIRECT_TARGET} PRIVATE -O2)
    endif()
  endforeach()
endif()
