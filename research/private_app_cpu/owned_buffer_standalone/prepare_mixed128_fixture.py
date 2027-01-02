#!/usr/bin/env python3
"""Original test-only exact first-party mixed128 fixture materialization.
No external supplier data, runtime product dependency, mount or timing.
An independently admitted launcher supplies a fresh standalone external
build root and exact CPython stock/module authority. Existing output is refused.
"""

import errno
import hashlib
import json
import os
import pathlib
import stat
import struct
import sys

# Two historical text snapshots retain exact data whose original graph paths
# change when this optional test is enrolled. All other donors remain original.
AUTHORITY = json.loads(r'''{
  "roles": {
    "research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt": {
      "path": "research/private_app_cpu/owned_buffer_standalone/mixed128_historical_CMakeLists.txt",
      "pin": [
        20487,
        "d6f99e34475686feb2573523580e25d1cb98badb427512426c5748b9459b5a5a",
        "c656e69e9fbf1c0af1ebad0c15520a8da50f0bea",
        "77639b26d025e645d889a1b9eeb515e2169b009921c3765042334c32ecf4c11e"
      ]
    },
    "research/private_app_cpu/owned_buffer_standalone/README.md": {
      "path": "research/private_app_cpu/owned_buffer_standalone/mixed128_historical_README.txt",
      "pin": [
        7114,
        "342b6962e8248677c7de09eff9819015c6b6c111863e78ec1d371dc2d7e4dd0c",
        "b307eea24be80b433fdc853ef5fe4dc194e8ae44",
        "b344f18ec40ef98041857d9ad45e4805d98f6522528a22707791d808448dcbc4"
      ]
    },
    "research/private_app_cpu/owned_workspace_app_v1.hpp": {
      "path": "research/private_app_cpu/owned_workspace_app_v1.hpp",
      "pin": [
        14768,
        "f9aee2218cdaf07a8e3e0e820d1c8c177299dc96f868ecda5e1424e34e15e099",
        "648ecad2948e68e4296b685d4209c06542cfe877",
        "935079b5283850230c04b2558c2b3f71b216b78c34a7f33b4de1f2a8d4d6baa7"
      ]
    },
    "research/private_app_cpu/owned_workspace_app_v1_tests.cpp": {
      "path": "research/private_app_cpu/owned_workspace_app_v1_tests.cpp",
      "pin": [
        20340,
        "7b45d2c2589ae8fb0a61030055e0295021cdbb47fc00b5b0f34553ae78c132b9",
        "df720042dda3e4dd06bec81b0e704549069c694b",
        "8560357462764065acd59fa13f9b77e109460c53648b8593493b02d8c3405f9d"
      ]
    },
    "research/private_app_cpu/owned_workspace_app_win32.cpp": {
      "path": "research/private_app_cpu/owned_workspace_app_win32.cpp",
      "pin": [
        2649,
        "5657b3b7f28f1db5493f4e8610d014dac1db45da4b1cfd4e25a1f05fce5ea452",
        "0d057f6b38d5e987208fc4ce8be0b060af71c18e",
        "17a9b741128d2874a5ebc811972c572648f87c053608276c2fef80c7cce5741c"
      ]
    },
    "research/private_app_cpu/volatile_sparse_volume_r0.hpp": {
      "path": "research/private_app_cpu/volatile_sparse_volume_r0.hpp",
      "pin": [
        32275,
        "83bfa2c27fc2a156b66cfe4779c8d703fb80b25b77e57ba742da271be835ac67",
        "d6c094829bd107c7e56b94155bfd53dc56555a8c",
        "cdc41854795a7989a5dc87b340954db6340709676e241064137cfe91143333cc"
      ]
    },
    "research/private_app_cpu/volatile_sparse_volume_r0_tests.cpp": {
      "path": "research/private_app_cpu/volatile_sparse_volume_r0_tests.cpp",
      "pin": [
        107387,
        "284f48828ba6c82c3f7595161df13bafe0c112ac656a2bc495cdcec76f80d16a",
        "6814db433b7b5fa47221104cf80631d03b41819f",
        "aa45d77441633a72711fb4fa4be4a17916d62fa5d513fe034c9c4f3ccce3d36d"
      ]
    },
    "research/common_cpu_block/owned_paid_record_lane_v1.cpp": {
      "path": "research/common_cpu_block/owned_paid_record_lane_v1.cpp",
      "pin": [
        18386,
        "22a1a1814013e701f29a4e7c1b618f940641b86dfb93ec083df8666a539efc76",
        "5c3f311bc9bde8bb60992ea2ab5939107d83c36f",
        "069a3f0c62b4f5ab1a7471552c2aadd7549946aa50db96a54e6394aa8fc9ca19"
      ]
    },
    "research/common_cpu_block/owned_stable_radix_predecessor.hpp": {
      "path": "research/common_cpu_block/owned_stable_radix_predecessor.hpp",
      "pin": [
        8288,
        "cb4f02b55e9cf9c4e6a88be9629e2634ddb11e3a2297ff1b56ae14e6b86f7677",
        "e083721551d421622cbdb8a28906d953cca51572",
        "7c6e3b4f20da3d5dc4aceaf900695d42e627c16c7208a2633b0d5f3073ccb18c"
      ]
    },
    "research/common_cpu_block/block_codec_v1_exact_rank_candidate.cpp": {
      "path": "research/common_cpu_block/block_codec_v1_exact_rank_candidate.cpp",
      "pin": [
        5944,
        "aa2ad57fe4e4a35520cf18e6e4756b81b1cc517154d884be150188606bd7155b",
        "350bf55bede127b68a4ccbdbe9ffdb1bbd89510c",
        "923e66a8bb25d9bcbefaa7962c7982e5097daf63697d5ac55af293d3e30bf716"
      ]
    },
    "research/common_cpu_block/owned_stable_radix_graph.hpp": {
      "path": "research/common_cpu_block/owned_stable_radix_graph.hpp",
      "pin": [
        5317,
        "bff82b6787c815b8e097b423dcf997d304653490cca590d0f400bc5aeacfdd0a",
        "22e8c878d2f2639045ebf5f0794dd100f9a70e93",
        "bbe70028cab240a90f0bfc5a872fdeecc4aca72c4cb7b92a5edd2cb6e1d17d2c"
      ]
    },
    "research/common_cpu_block/block_codec_v1.cpp": {
      "path": "research/common_cpu_block/block_codec_v1.cpp",
      "pin": [
        27906,
        "c8a5ae8e77ea326d8fbf3b2270e1ca9cc3a4f4473634a8f5633ed457424e088f",
        "245a449a0f03cf285018bb98ac882959bb91de63",
        "cfc52ed7d29de11450405189352965fd579170651d26008b656b2efe2420f19a"
      ]
    },
    "research/decimal_lane/context_rank/cr_joint_schedule_reference.hpp": {
      "path": "research/decimal_lane/context_rank/cr_joint_schedule_reference.hpp",
      "pin": [
        17894,
        "45b95d0d02a15a779cf4e6d2a8dd38b846a0aafc6d07d5b127fd3fde71474e09",
        "7c1e8a5c37848c0eee7498812ba2b234270d655c",
        "0c8a98a11f6b99a95f09c295fb643452023b353ef76ed305f4144b3c748d900e"
      ]
    },
    "research/decimal_lane/context_rank/context_rank_frame.hpp": {
      "path": "research/decimal_lane/context_rank/context_rank_frame.hpp",
      "pin": [
        11003,
        "60b9be936defadd2d1d7ee661ea2566c2d5a98881ca7d74c39fc14fe4badc18d",
        "f457dd1295f90e94af005826789d6ed2b1c55b03",
        "21117d058b8319ee4c906dc181a2070c73e9dcb96e5dfc77f1a7ae55780957d5"
      ]
    },
    "research/decimal_lane/context_rank/cr_joint_literal_frame.hpp": {
      "path": "research/decimal_lane/context_rank/cr_joint_literal_frame.hpp",
      "pin": [
        18753,
        "150b662c71824f8af544997ab4b92112c220cb6f37c96ccecbc589609bc3d4d5",
        "e128986bb8023adf7921425ccf27a86a0883f3f6",
        "40e0ad5342b32aa2dc9d35995f6073f8ba7b8b3541aa7caef37bdd8daa9afea0"
      ]
    },
    "research/decimal_lane/context_rank/context_rank_reference.hpp": {
      "path": "research/decimal_lane/context_rank/context_rank_reference.hpp",
      "pin": [
        15402,
        "b12de86c4eaccb9c9565152076715a7a15ab3f2e31d926319eba2366404ad5a2",
        "d5a63ae41d4e1ad0420d6c640213c4ef06757ef9",
        "449deeb512eb8b23126d5475cf9056d50bc8b816f4d9576db6b4cd122e297a3a"
      ]
    },
    "research/decimal_lane/context_rank/cr_jt_reference.hpp": {
      "path": "research/decimal_lane/context_rank/cr_jt_reference.hpp",
      "pin": [
        14102,
        "64a8bf7bdb47c9cd4c6726b72aa2fb0e967b275242d5234b7a0e1676db40be45",
        "67512f03d919b60bbc7e526f8e7cbbfe36a0d26a",
        "4c664660f7ea196586e2fe2ca23a3470278da3c9846129de95f659e2e0c7c51a"
      ]
    },
    "research/decimal_lane/context_rank/cr_joint_tail_frame.hpp": {
      "path": "research/decimal_lane/context_rank/cr_joint_tail_frame.hpp",
      "pin": [
        18646,
        "fa8e60e1313a32b5970ae3d57400d16f0917765a618e73f838962af657504eeb",
        "f4e43637c14e04eb6744eaa88e05825374ba0cf3",
        "56cdfb168efb8c821f5006af52e5c7da0e529cf7eb3c9be78c36408c395823e7"
      ]
    },
    "research/decimal_lane/context_rank/cr_joint_schedule_frame.hpp": {
      "path": "research/decimal_lane/context_rank/cr_joint_schedule_frame.hpp",
      "pin": [
        11826,
        "85afb195a08e614ca8ddc85006812766903dfbaf899404fa783b71e49fee26ec",
        "35a24a9d875631706a504aabc68436c3ae8a13e7",
        "7aa96ec9e35a33cc2d5ce0760fe5304dd573ff95be7794899c99810f34f3b120"
      ]
    },
    "research/decimal_lane/context_rank/cr_joint_residual_reference.hpp": {
      "path": "research/decimal_lane/context_rank/cr_joint_residual_reference.hpp",
      "pin": [
        18339,
        "cf3a81814f4e09a87a4280496140b16541ecb1bdb034b8a36e050fb2ddf45423",
        "92b89ee2914b745b6757d327519f94a74baf7e5f",
        "808d6eef9657dc09b082cc588fcb3576602eba7bf17662400290e9390216c68d"
      ]
    },
    "research/decimal_lane/context_rank/cr_jl_reference.hpp": {
      "path": "research/decimal_lane/context_rank/cr_jl_reference.hpp",
      "pin": [
        16576,
        "0a02a766ab47697089be0a8257287a8171c74a096cd7a6af5646e80bc815e6b2",
        "07968dcdfb5a8288232c3c4830fd62619bd763b4",
        "859e337c8350a6c0d56a0f463ba645da47934ebf61cec186f26366a40a44f56e"
      ]
    },
    "research/private_app_cpu/private_workspace_command_v1.cpp": {
      "path": "research/private_app_cpu/private_workspace_command_v1.cpp",
      "pin": [
        5507,
        "34b1244cfc3d775a71a64f1e2cdc6fdb69460369d13a315320e13dda83a2112e",
        "e3592f1590771df8c4cabdf4764169858c331536",
        "04ab9e79863e3c0917fdd02746b86d71001fdb2120c167b90b49fa457b9b8457"
      ]
    },
    "research/private_app_cpu/pressure_workspace_v1.cpp": {
      "path": "research/private_app_cpu/pressure_workspace_v1.cpp",
      "pin": [
        26925,
        "193dad5eb32161682da4f2e91a3a4fcdff3b3544ca555deb199d56a2b027c39c",
        "37025b9d756f058f5969f7441517dad26d75c351",
        "0cadb7a8af46e0b4ea1800f029ddd644443e20a2f2e660c1fe4a00bce9145045"
      ]
    },
    "research/private_app_cpu/common_block_store/snapshot_manifest_v1.cpp": {
      "path": "research/private_app_cpu/common_block_store/snapshot_manifest_v1.cpp",
      "pin": [
        20050,
        "7557f0531bfa6c914f107391e8eb4a4f152bd3930ba82398a368fe3a898b95a3",
        "500483ca6e77756db43be4a46e5e273a57963ded",
        "196bf4280628673f82b31ceb3f7cb0ec18e2fd8bbc1cb3747b5ec8abd06f65ff"
      ]
    },
    "research/private_app_cpu/owned_v3_dataset/owned_v3_dataset_api.cpp": {
      "path": "research/private_app_cpu/owned_v3_dataset/owned_v3_dataset_api.cpp",
      "pin": [
        27700,
        "d948c57e8c0b8be78523ce378f82bfc22253694928d811c4c9964f895e77669d",
        "10c69c177e7d9b0bd227175f1e6397490ad98ed6",
        "1acc46b29d24f23545414311b90fc8076ffbcca653579777f70e0374041d504b"
      ]
    },
    "research/private_app_cpu/common_block_store/win32_pressure_sample_model.hpp": {
      "path": "research/private_app_cpu/common_block_store/win32_pressure_sample_model.hpp",
      "pin": [
        8520,
        "6f76a4e6d79c21f6fa4f0a8133a17874ffa299020ac1b1771969cc24eb4af038",
        "afb8b7b623748dbb3ef47197338b3614e3b1c789",
        "1c6a2b5fdc85ee1a7cfca3f23b21e7e28723bd91dea100387d876fa25e0b9bdc"
      ]
    },
    "research/private_app_cpu/common_block_store/block_store_v1.hpp": {
      "path": "research/private_app_cpu/common_block_store/block_store_v1.hpp",
      "pin": [
        7071,
        "dfbd1eb7ea3f054351a4a3dafd7952d94d96c85fd6accfa8d30bb8a66dc3cf0d",
        "2af751e2ec1c39fb60885da784444fd92666c089",
        "1e46a830ee570d5ebcab6abd55ca76419eb3ea87071c58a82f50ea15832480c6"
      ]
    },
    "research/private_app_cpu/owned_v2_geometry/owned_v2_record.hpp": {
      "path": "research/private_app_cpu/owned_v2_geometry/owned_v2_record.hpp",
      "pin": [
        10466,
        "a7f3bf14e9f4a74dbe566864be4ad6574391205fa82c0ee581b17f00286e4fa0",
        "b905fe8f27eef94d35088f6bf928db760200f4a8",
        "1e8210dea22f33dca8787193c8c2438c935fcf47562943840c1a7c544b213199"
      ]
    },
    "research/private_app_cpu/private_workspace_v1_cli.cpp": {
      "path": "research/private_app_cpu/private_workspace_v1_cli.cpp",
      "pin": [
        4982,
        "60fd08777075b60d61db6567b701a24edf9b01fb0be0b901ef8e80e21d882fec",
        "7c7b025e76ffbd5f6e11f26f5cab10b8e1052372",
        "2184a7711af59ac1fb4830db1d54be98ea7ed4c3a22f2e9e63f379a761fb283d"
      ]
    },
    "research/private_app_cpu/pressure_workspace_gui_mailbox_v1.hpp": {
      "path": "research/private_app_cpu/pressure_workspace_gui_mailbox_v1.hpp",
      "pin": [
        15371,
        "20ca34a2bdd694a3d3939a364b58c028bf44c45b40246ad84c520263604eb0bb",
        "2734b106c83831df25cb23b47dd7f196aba297e7",
        "28c4cb6384e51db997ad0286238c3ee2a750b13cd4c03e619323deb4ca0a8738"
      ]
    },
    "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan.hpp": {
      "path": "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan.hpp",
      "pin": [
        13530,
        "a0d2b2c89f465689cebf50625d20c14e1e0d1bbb7545f50f464504b6326a1522",
        "7532f85aee592497b254ae806f319f1734bc026a",
        "2cbb4495369a2622928d303386f5514e4432cfbd4f9118f9396a91a91832c946"
      ]
    },
    "research/private_app_cpu/private_workspace_v1.cpp": {
      "path": "research/private_app_cpu/private_workspace_v1.cpp",
      "pin": [
        12418,
        "21274cb8d4a34ce9140c320f2f294188a5ecfdb754f7e6e860275a2482a7a8da",
        "b0e33377f3b1c7c3d98969481bc370c601194656",
        "59ef1ff74b60e583117a9364187b9a37719cb7fe20a638aeb28c19dc36328601"
      ]
    },
    "research/private_app_cpu/common_block_store/block_store_v1.cpp": {
      "path": "research/private_app_cpu/common_block_store/block_store_v1.cpp",
      "pin": [
        26405,
        "cbd3413402d8455a046ad777798c077274b97dcec3837be405ee25411735a85e",
        "5fafa4e5e146be81f42ff2d2c27708c9e0872d1d",
        "6253e0ffdb45bc428a3d9860f3054d26667ee74694134339617fdf687ddec268"
      ]
    },
    "research/private_app_cpu/pressure_workspace_v1.hpp": {
      "path": "research/private_app_cpu/pressure_workspace_v1.hpp",
      "pin": [
        4802,
        "f11ab032b91ab1e56e952696440743ae39fec6d2d4c82aedacf7e7842e0afad2",
        "a8f1a68d60de66431faec502a648ae11173e6022",
        "67bd17aeda3b8a38baa35d61516e2f84af78b43365ff7755d94b68fa2d85df18"
      ]
    },
    "research/private_app_cpu/owned_v3_dataset/owned_v3_dataset_api.hpp": {
      "path": "research/private_app_cpu/owned_v3_dataset/owned_v3_dataset_api.hpp",
      "pin": [
        4777,
        "7117d6058a79f5b64b6012ec3896f042d69d3bdb90d3c5af011e222f6b7dfcae",
        "9ecab4830855d0b9f132027e1cba66a81bdbdade",
        "69b98e6eb81fda589ce80ffeb4a4ac70188fa80891f0083218fb5f6501467c43"
      ]
    },
    "research/private_app_cpu/owned_clean_phrase/owned_suffix_proof.hpp": {
      "path": "research/private_app_cpu/owned_clean_phrase/owned_suffix_proof.hpp",
      "pin": [
        10515,
        "7613f1265bdb6021153e806e7f489ea5808344b8b18a28b6afacbfc9633ebcd4",
        "1ff2af05c67a42335fb09ebeb92deefd3b0797fb",
        "6aac095c44337ce84d65ee974c5225c7334f67a8174cd3ccb2259f3dc386b397"
      ]
    },
    "research/private_app_cpu/common_block_store/pressure_store_v1.cpp": {
      "path": "research/private_app_cpu/common_block_store/pressure_store_v1.cpp",
      "pin": [
        27728,
        "70150a09ef77a769db65eb1d00b7c3ab15ab4e9cf79cce9a0362bbb751ba2ec7",
        "dcb40244bbf76eeb0a65dd34709aa868416fa895",
        "6c1b006043403018953d26a5ab92b813d631a8f32826a7f75fb5b5d5e51631b9"
      ]
    },
    "research/private_app_cpu/common_block_store/win32_pressure_session_v1.cpp": {
      "path": "research/private_app_cpu/common_block_store/win32_pressure_session_v1.cpp",
      "pin": [
        11074,
        "d6e4178c6b29086ac7048704cf5b0970ad5f8eebf803cc257a5c67a0603eaf31",
        "9f9d743c6627050141810ce25477b17b73cfd5ca",
        "71ca7be9b140291c77b037756319d46f6c723fab3ed296dc1c22abd0678d660a"
      ]
    },
    "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp": {
      "path": "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp",
      "pin": [
        22230,
        "cf21ef973b481e3ff59ebf24a4a97cfc4a92f23048836ea511fb22c6e8df673b",
        "dc19a5ab6e46878a377aaf06fc7855413c80e737",
        "7207802f4af0f124bb51effae16684b85f36cc5ff8f2d9d17d56757826083aac"
      ]
    },
    "research/private_app_cpu/pressure_workspace_gui_native_shaped_ops_v1.hpp": {
      "path": "research/private_app_cpu/pressure_workspace_gui_native_shaped_ops_v1.hpp",
      "pin": [
        19312,
        "7c89e4b2a7eed2e6e4e3f0cf99a62f626eefe6265912f78d6428a3a427b7700f",
        "03b4f6b7a101e737cdf05662d56ffbcb7f789b3a",
        "72b9789cc4fb94db9970191a20c068a97be7d9d838f8827d9d4ebf8258c049a9"
      ]
    },
    "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.cpp": {
      "path": "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.cpp",
      "pin": [
        15360,
        "c61ddefc8e6a298f94055176f76c397eb4874b1b87dcc9a926a036a8cad0fe6f",
        "75da9d85492e872e64f8a5423b0f79107bb1871c",
        "7ad63be2249a5024acbfc19d777d64ec03bce7f765e53c296b322eb94a67bde0"
      ]
    },
    "research/private_app_cpu/owned_dataset_session.hpp": {
      "path": "research/private_app_cpu/owned_dataset_session.hpp",
      "pin": [
        27270,
        "083bfddff142e2712f5c05f01728323ae28987ab6e747e4a64ab425fa446d6d7",
        "1f9f67170db69de3bf06788da5a3f75a6d1d80f5",
        "8e31bd2f057026c0feed2aae9201b71ec8b0d967680ced9f737a887c84a712ba"
      ]
    },
    "research/private_app_cpu/owned_dataset_file_bridge.hpp": {
      "path": "research/private_app_cpu/owned_dataset_file_bridge.hpp",
      "pin": [
        34926,
        "4e1f332d25d742819d90985b67358687cdcc4d567122c7cf0066b011970c0ee5",
        "56466a0b3c66fb40f5cb877f47c4d68a485c0c32",
        "98490bc47df47915034aa0b7f89b15f3f60495978e30f2fc2be56eaa103a352c"
      ]
    }
  },
  "layout": [
    [
      "research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt",
      4096,
      505,
      [
        20992,
        "2167cf5789dc9e9f4c16bea1a754c7eb86e44c763eb1dc5a362137ae6c8bd39f",
        "fadebd514a19c3e73590337bfc2c05180f2607a3",
        "b4402ac1b8650b97ec649a7b4ec1ef5d5c02f59d894d63de5915eb8aab67a2b7"
      ]
    ],
    [
      "research/private_app_cpu/owned_buffer_standalone/README.md",
      32768,
      54,
      [
        7168,
        "7d0450f84e6a348b3c067581d490c3ccbfd13ce47745c56b80c534455fd63e1b",
        "11a1a14dd210a793531490fa4404f384d9dfda8c",
        "0bd3c6548106d22224052897551407bd09d4e4fc20c3be555db0f11e5e74bae6"
      ]
    ],
    [
      "research/private_app_cpu/owned_workspace_app_v1.hpp",
      45056,
      80,
      [
        14848,
        "5132f2dd7026a4b812a5024a367dae911bb117a80d22ab23ed9db7861d04d374",
        "5d53ec2aea962dd513eda48aab5832ce6924d945",
        "d6fbc0fb03bc49e3662d22d242ff5cd4be3bf834f258492f01e50b41d380b4dd"
      ]
    ],
    [
      "research/private_app_cpu/owned_workspace_app_v1_tests.cpp",
      65536,
      140,
      [
        20480,
        "2bc98c649fc6b6e45203e1e8bb558b927df1b7ae201b70cc546c925752eedd71",
        "d8a3b457ad12f133ed0b49399c816db7b3cad7c3",
        "981ab5fe1a7ba5ff5b1ccdc1d451fffccf19b39f44dfc642b59f20dddfd0956a"
      ]
    ],
    [
      "research/private_app_cpu/owned_workspace_app_win32.cpp",
      90112,
      423,
      [
        3072,
        "2afb396e850f4036531957d359f456735f81a50e1c4e65aac121c420839e09cc",
        "163f628020e7c2b6bfde8a32ffa7fe2099a27f0a",
        "915f30c53de2bd0c84aa1cc65e9f39b8df3859eccc006d38038fd005ffe133c4"
      ]
    ],
    [
      "research/private_app_cpu/volatile_sparse_volume_r0.hpp",
      98304,
      493,
      [
        32768,
        "b2a30e754cb9f24cd5d95278b1512316a86209ee75c3b2293673f03558a94d13",
        "4a28b36b656116f53d1f7039ede38bc9d5b90443",
        "26d37e17d30e3d981143821fb43bbbe52272bd5d6662c07b12664d6b33f7585d"
      ]
    ],
    [
      "research/private_app_cpu/volatile_sparse_volume_r0_tests.cpp",
      135168,
      133,
      [
        107520,
        "2e6ab78a0289198fe28af8ebdbf9ddded07dc24f1758d3346537ab0a8f475221",
        "bc3c4f9659f6af3e31d1f1fde984a8134542fe6e",
        "9dea3e181d844f5f57260ec23d3a7e9b1d136d274aa1d513331dedcd3fa38534"
      ]
    ]
  ],
  "heldout": [
    [
      "research/common_cpu_block/owned_paid_record_lane_v1.cpp",
      "common_cpu_block",
      0,
      18386
    ],
    [
      "research/common_cpu_block/owned_stable_radix_predecessor.hpp",
      "common_cpu_block",
      18386,
      8288
    ],
    [
      "research/common_cpu_block/block_codec_v1_exact_rank_candidate.cpp",
      "common_cpu_block",
      26674,
      5944
    ],
    [
      "research/common_cpu_block/owned_stable_radix_graph.hpp",
      "common_cpu_block",
      32618,
      5317
    ],
    [
      "research/common_cpu_block/block_codec_v1.cpp",
      "common_cpu_block",
      37935,
      27601
    ],
    [
      "research/decimal_lane/context_rank/cr_joint_schedule_reference.hpp",
      "context_rank",
      0,
      17894
    ],
    [
      "research/decimal_lane/context_rank/context_rank_frame.hpp",
      "context_rank",
      17894,
      11003
    ],
    [
      "research/decimal_lane/context_rank/cr_joint_literal_frame.hpp",
      "context_rank",
      28897,
      18753
    ],
    [
      "research/decimal_lane/context_rank/context_rank_reference.hpp",
      "context_rank",
      47650,
      15402
    ],
    [
      "research/decimal_lane/context_rank/cr_jt_reference.hpp",
      "context_rank",
      63052,
      14102
    ],
    [
      "research/decimal_lane/context_rank/cr_joint_tail_frame.hpp",
      "context_rank",
      77154,
      18646
    ],
    [
      "research/decimal_lane/context_rank/cr_joint_schedule_frame.hpp",
      "context_rank",
      95800,
      11826
    ],
    [
      "research/decimal_lane/context_rank/cr_joint_residual_reference.hpp",
      "context_rank",
      107626,
      18339
    ],
    [
      "research/decimal_lane/context_rank/cr_jl_reference.hpp",
      "context_rank",
      125965,
      5107
    ],
    [
      "research/private_app_cpu/private_workspace_command_v1.cpp",
      "private_app_cpu",
      0,
      5507
    ],
    [
      "research/private_app_cpu/pressure_workspace_v1.cpp",
      "private_app_cpu",
      5507,
      26925
    ],
    [
      "research/private_app_cpu/common_block_store/snapshot_manifest_v1.cpp",
      "private_app_cpu",
      32432,
      20050
    ],
    [
      "research/private_app_cpu/owned_v3_dataset/owned_v3_dataset_api.cpp",
      "private_app_cpu",
      52482,
      27700
    ],
    [
      "research/private_app_cpu/common_block_store/win32_pressure_sample_model.hpp",
      "private_app_cpu",
      80182,
      8520
    ],
    [
      "research/private_app_cpu/common_block_store/block_store_v1.hpp",
      "private_app_cpu",
      88702,
      7071
    ],
    [
      "research/private_app_cpu/owned_v2_geometry/owned_v2_record.hpp",
      "private_app_cpu",
      95773,
      10466
    ],
    [
      "research/private_app_cpu/private_workspace_v1_cli.cpp",
      "private_app_cpu",
      106239,
      4982
    ],
    [
      "research/private_app_cpu/pressure_workspace_gui_mailbox_v1.hpp",
      "private_app_cpu",
      111221,
      15371
    ],
    [
      "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan.hpp",
      "private_app_cpu",
      126592,
      13530
    ],
    [
      "research/private_app_cpu/private_workspace_v1.cpp",
      "private_app_cpu",
      140122,
      12418
    ],
    [
      "research/private_app_cpu/common_block_store/block_store_v1.cpp",
      "private_app_cpu",
      152540,
      26405
    ],
    [
      "research/private_app_cpu/pressure_workspace_v1.hpp",
      "private_app_cpu",
      178945,
      4802
    ],
    [
      "research/private_app_cpu/owned_v3_dataset/owned_v3_dataset_api.hpp",
      "private_app_cpu",
      183747,
      4777
    ],
    [
      "research/private_app_cpu/owned_clean_phrase/owned_suffix_proof.hpp",
      "private_app_cpu",
      188524,
      10515
    ],
    [
      "research/private_app_cpu/common_block_store/pressure_store_v1.cpp",
      "private_app_cpu",
      199039,
      27728
    ],
    [
      "research/private_app_cpu/common_block_store/win32_pressure_session_v1.cpp",
      "private_app_cpu",
      226767,
      11074
    ],
    [
      "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp",
      "private_app_cpu",
      237841,
      22230
    ],
    [
      "research/private_app_cpu/pressure_workspace_gui_native_shaped_ops_v1.hpp",
      "private_app_cpu",
      260071,
      19312
    ],
    [
      "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.cpp",
      "private_app_cpu",
      279383,
      15360
    ],
    [
      "research/private_app_cpu/owned_dataset_session.hpp",
      "private_app_cpu",
      294743,
      27270
    ],
    [
      "research/private_app_cpu/owned_dataset_file_bridge.hpp",
      "private_app_cpu",
      322013,
      5667
    ]
  ],
  "pages": [
    [
      65536,
      "5c4d6d6a301ffb5bec52cfce253f2728dd4aaf3676332d85df2310835104e755",
      "2bf78fb58330d845ef9d8a466609f96159b3bd6d",
      "b76b9fabd5eded42be65f26ff3f5adddaa20549b958888b79c9f192742e9975d"
    ],
    [
      65536,
      "22515917c56d47409e005c61968d8177c35a3adb0cafb59e6c577e0834f4cc9f",
      "a3a4304891e17d4249f422658b637f57c065c0cb",
      "dbdc10821127f39ec4e17f81bb6077cf9860d2221c294d31b0a54a7955c42558"
    ],
    [
      65536,
      "9334549d3d806d6db209397bc268eae37631ac35b6b21e1994788e51fa2b15c8",
      "e275c7a4e2333688fa1fe3cc491a3529bf307276",
      "79a49988c74cee3136b110632875a01489cbeb777aa06b5318c277bf4ac33490"
    ],
    [
      65536,
      "0ff84f03706e8623b2f7b539cdfbbea2b85aca117215d64a8161fe798187bdd5",
      "a36026c7a78ef818675a68dfc5867987435d0c14",
      "0de3a975053e2be382fcae26e0f503e5fbd9bb50480a4f6a8464bb6f0cf315cb"
    ],
    [
      65536,
      "09d9654e5d39b2b765e0610cca560c03af34ac139fa66fafc1a4a93de374fae3",
      "2bc9c91fa2c5bf62e36058ce449d6d25e6700dc2",
      "29b7a6d881884e7f69c9860c2ebe8b1aa84e45b5f8d7553d2ea868290e324e8c"
    ],
    [
      65536,
      "1185453e1ea3a270672d039f3e1390fe9755e967e69f7642d6df98d1c15660ca",
      "ca01c7be390bc01dd65f599eef06037d3266f480",
      "4c7e7f44919c0c77bb02dc9dcfb4f4b42e9954ba23d45fde8867aaa4ac996ad0"
    ],
    [
      65536,
      "706b4388fe83268e327732c72ef0922cbe690871d97e4ecf15d0f6a9d3c4df7d",
      "965a5720985263247ef5d6d3cf0c3606406c1565",
      "8af3ccecd3a23c9a6f3ed4f3942cc12867c251afd1ebbaa7093516653f4804e9"
    ],
    [
      65536,
      "97050e56010225bd1e898cc3f4d4272aa4fb6ce6dc442875598f7448c6eff1d3",
      "fe5324a2781949827284b3a5534e14c700a38e9b",
      "4e0ec1c67754f0d3ee0affcf6bb7148d6d67d0da8d6eaa5c01eedb47a2b2aecd"
    ],
    [
      65536,
      "dea4956df566e12cd17660c770f345338360040aa16dfb4d97dfa3102e7921b2",
      "a6ecfd28d655b0ae197d928cbac377c99e8a0abe",
      "c5f8e63a13b129e6077f1d0ea89821c9cf3e05c93660e884521d0eaea65894ca"
    ],
    [
      65536,
      "99f7ccaf3dbdd74fb7cc39f126f706c392251ced9c68cc4ad7b28410c067ac5a",
      "4aca7dc7b353d4941a54ac50f970e42e8474f5a4",
      "3dff79cc96864486f50ca0f6eab1eac9506d1a37e77fe368162528d6e8ba67c7"
    ],
    [
      65536,
      "0ed5de0d124f4f15ce3b5cfb9094a64214010e08e603e9ca67fc59b0a4146ede",
      "936f08d4c6f0266b44215dbd23c8b738ec813afc",
      "6a91dbeba22599435aa8980dac1028eeaa070e8606767f2ad12423b1b1a72167"
    ],
    [
      65536,
      "3e80ecb2a3ef45edef99f9832a8690ef580ce9e2308d24a74682d7e4f96a5b02",
      "ecbccd2537eb08384e1724ace5b682e72e996935",
      "df115ecfd81a9dd504517a155bc4c67a308948a5887f902ff8a572b2d385d973"
    ],
    [
      65536,
      "bc1ccdeb8b7b45ebcf350ba4f2693626ee00b77a1deb65536e3bf10bf083bb7d",
      "04d4a5e87bf7fda15846075badfb7c1617f9d683",
      "ebfb982d4867f0872fe56e5d676e870a1fbada9d4ad2aeafab773c7d9d477123"
    ],
    [
      65536,
      "2d65d3020f0df072c470f18bf4d493d1c782dec7378ef7170a41f5b9e11a483c",
      "fdea0b5df3e86ba6ae7d0df05989430ebad45b62",
      "20431a77e011b09133c9ea2c0532ccd53bec8a6fafb7a3c126dce01aac7bb1f0"
    ]
  ],
  "expected": {
    "initial-1MiB.raw": [
      1048576,
      "6d20a78e3ed80a789f2f5800203ba5cadee813ec7eb7769944890e4e9d649476",
      "c7f51f9ac035dc60aee08fd60b75797fb8d2771e",
      "5c13f6d95fd35bc6fdc487579dd1df0cd863b0ce8cb7d53bfa628249f02d8343"
    ],
    "prefix128-schedule.raw": [
      640,
      "371cd8be31101fa52a72318e9c56e63d7d8329fe41deeb03da9db7a47f1866ef",
      "747e9ca1b6e2a7cd40edf8ec07efc89550bb1dc4",
      "243b5990e42be1dbe83e268660d992a0e8599265ae7b8a407440458c156d43be"
    ],
    "prefix128-write-stream.raw": [
      172032,
      "0f06b355b684147bf58125579c88c30cbb13943139600ebf020001c9f183a54e",
      "f87f385b32b21bb89306abc7974ae1deb4919dea",
      "974c6273bc4172b59cff31e8a7e2e9c5997ee98a7dc356b4e1dda858bbb9d3d4"
    ],
    "prefix128-read-stream.raw": [
      352256,
      "887aec65359b92f506875c64ccc01ef7e1510b8ecfbe250f99c91d89984a852e",
      "09ba8e464a0e66eb6880f5e997d6c2e10aa408af",
      "9f122d0aa638f01ad4fdf20d893f86cc0dfd950c915feb7955f586da1a707d74"
    ],
    "prefix128-trace.raw": [
      22400,
      "192923578cbd8dd14292879d2fd967bd15be414cd229d96af928335762f5ea2e",
      "82c9b27edcfe87de03e906523e34cd0290a3bf9f",
      "78a23a29106d255906c4e362bd82596cff3f03c4cde0021ce42e14ab85cd69b7"
    ],
    "prefix128-final-1MiB.raw": [
      1048576,
      "73d2589afeb698ba1d599aa853d167b9a49c43040e2ab5c79379ca917bd348ad",
      "1337f06582321b72a0585351aedbb35939449259",
      "8ce574947cfbbe4d5272832cdeb2f3324c3784eb99a703965f8b708c0cdbebaa"
    ],
    "prefix128-final-meta.raw": [
      656,
      "24b0ac077d4a62955c129a6653022a00e297f8ee682592895cede35bb4d0e686",
      "8ff2dfeb973c858cf55f5cb56561f632fee14ba6",
      "c5c5804d90011bf64f4cdd8487617cb36783055880ebf831a9ca894055a52ece"
    ]
  }
}''')
FULL_EXPECTED = json.loads(r'''{
  "full1024-final-1MiB.raw": [
    1048576,
    "284c174987b4f6e99af72e3075622908f9c1efc4b888638720cbe09191eb8aa4",
    "7bb73581aea07e87b24775d38d079a99b99df74c",
    "9ae29066fba0f25628674cd3b65d9c45279ae0b0b27a461a59039a113d8b37d4"
  ],
  "full1024-final-meta.raw": [
    656,
    "71b3e134f200a64414733e5f9b0883a8cddd4d167b65640c539e9b8ad292becb",
    "c735b8ff6ea029b5592280bfec1dcea3fdf97f07",
    "55900bf09d133cd63b227d733778796066f9a04b081975bf1e628a184aa51370"
  ],
  "initial-1MiB.raw": [
    1048576,
    "6d20a78e3ed80a789f2f5800203ba5cadee813ec7eb7769944890e4e9d649476",
    "c7f51f9ac035dc60aee08fd60b75797fb8d2771e",
    "5c13f6d95fd35bc6fdc487579dd1df0cd863b0ce8cb7d53bfa628249f02d8343"
  ],
  "read-stream-1024.raw": [
    2936832,
    "dd2349b592d0f6eb0661abd69cba29b6823cd5c2010c9b579cef7b99d7d87bc5",
    "9538e435e26a09f6a9a477e002b25673e452aef0",
    "1b5c86a3624b2d3169beea1bbab80607d1723e776d4dbd3d6f3777a698e034c2"
  ],
  "schedule-1024.raw": [
    5120,
    "2f217c40feb93f1ef56d9995f104249f8a6f1c6830d1f3db4b4557f7a520a6aa",
    "06b3fe24f4445c79503c4b321947aa1c94f6c64f",
    "5767c971ce5c05857bb6a1bb1761ea76390f865b6123f1d81ee171b248c98097"
  ],
  "trace-1024.raw": [
    179200,
    "3185ccb23acf868b21448838566c560ada23d6cd4e71517318020c477100d5a2",
    "19e406121e7bf7b8af1a14e5d4b62a560ad2943a",
    "c19962fe4334ec1bd788dec33e9a4c71347b88079c113295368a97bc5bcb5c43"
  ],
  "write-stream-1024.raw": [
    1257472,
    "80cd2ea6a6a9bb69864ae74245eb09ef55d7c45e23ec7fc04b0e816d2ed5d3e7",
    "9d12388e67d5df61415a4ddf3d48cced6c79f5b8",
    "6539f0e41ad7f65a890edb9afdba36de0288e2362718caf48d00828816fc9361"
  ]
}''')

PAGE = 65536
IMAGE = 16 * PAGE
BLOCK = 4096
MAX_SOURCE = 131072
MAX_READ = 65536
OUTPUT_NAME = "mixed128-fixture"
FULL_OUTPUT_NAME = "mixed1024-fixture"
DIRECT128_OUTPUT_NAME = "mixed128-direct-fixture"
DIRECT1024_OUTPUT_NAME = "mixed1024-direct-fixture"
DIRECT128_TRACE_PIN = [
    22400,
    "3f197e57a455a35122038d1b2f105e3695f44e965380018a670ee97eb81063c3",
    "05d239898200b5375dbc04abff1ad50f91044960",
    "a8379c91a763523ae0acb12a88f8884635e511ec7d0eea11a07cb691e2552a0e",
]
DIRECT1024_TRACE_PIN = [
    179200,
    "93711a76eb2de813a592b43f2451e9b8387188e2d4307805468960cae330726c",
    "e31d4604a76720e7d49c4d18bed6c36d096c2bca",
    "e6268729cfc47957a042e730ea6235bc399cf1d4f3ec7e5a5006b99d0cc261ec",
]
DIRECT128_FLAGS_PIN = [
    128,
    "d6069e3fa78e26d8107c0ed57aa769952562ec3ce9388c793c800ba88d279004",
    "eb2935346e70a486a39964251e124977480ba2f3",
    "cf7a0d7a20c3e1805188b8c3ff270f0cd99631eff4b11fd450e94b3e76f27080",
]
DIRECT1024_FLAGS_PIN = [
    1024,
    "ee52a2ea3de0c18a51f264efc4930e14bea12fb701486add992a6a74854fb300",
    "8dda49b8aafa90563f981b77d99770c2e6d8ba5b",
    "f42f02a9ef04972fe17b6059695b9d018513f66e0886c6a6b77f90a194210ce6",
]
FULL_READ_STREAM_BYTES = 2936832


class Hold(Exception):
    pass


def need(ok):
    if not ok:
        raise Hold()


def sha(raw):
    return hashlib.sha256(raw).digest()


def pin(raw):
    blob = b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
    return [len(raw), sha(raw).hex(), hashlib.sha1(blob, usedforsecurity=False).hexdigest(), sha(blob).hex()]


def leaf_mark(st):
    return st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def ordinary_directory(path):
    need(path.is_absolute() and ".." not in path.parts)
    for node in reversed((path, *path.parents)):
        st = os.lstat(node)
        need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode))


def closed(fd):
    need(os.close(fd) is None)
    try:
        os.fstat(fd)
    except OSError as exc:
        need(exc.errno == errno.EBADF)
    else:
        raise Hold()


def read_pass(fd, count, *, full_read_stream=False):
    need(type(full_read_stream) is bool and type(count) is int and
         (count == FULL_READ_STREAM_BYTES if full_read_stream else 0 < count <= 2 * IMAGE))
    result = bytearray(count)
    offset = 0
    attempts = 0
    cap = (count + MAX_READ - 1) // MAX_READ + 1 + 8
    while offset < count:
        need(attempts < cap)
        ask = min(MAX_READ, count - offset)
        attempts += 1
        part = os.read(fd, ask)
        need(type(part) is bytes and 0 < len(part) <= ask)
        result[offset:offset + len(part)] = part
        offset += len(part)
    need(attempts < cap and os.read(fd, 1) == b"")
    return bytes(result)


def exact_read(path, expected, held):
    ordinary_directory(path.parent)
    named = os.lstat(path)
    need(stat.S_ISREG(named.st_mode) and named.st_nlink == 1 and
         named.st_size == expected[0])
    # Any acquisition/read exception terminates without an explicit retry or
    # cleanup of uncertain descriptors; no publication is credited.
    slot = [None, path, leaf_mark(named)]
    held.append(slot)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    slot[0] = fd
    need(leaf_mark(os.fstat(fd)) == leaf_mark(named))
    first = read_pass(fd, named.st_size)
    need(pin(first) == expected and os.lseek(fd, 0, os.SEEK_SET) == 0)
    second = read_pass(fd, named.st_size)
    need(first == second and pin(second) == expected and
         leaf_mark(os.fstat(fd)) == leaf_mark(named) == leaf_mark(os.lstat(path)))
    return first


def retire_exact(held):
    for fd, path, mark in held:
        ordinary_directory(path.parent)
        need(leaf_mark(os.fstat(fd)) == mark == leaf_mark(os.lstat(path)))
    while held:
        fd, path, mark = held[-1]
        closed(fd)
        held.pop()
        ordinary_directory(path.parent)
        need(leaf_mark(os.lstat(path)) == mark)


def source_bytes(root):
    roles = AUTHORITY["roles"]
    need(type(roles) is dict and len(roles) == 43)
    # Restore the exact historical app inputs from the two fixed current stop-control roles.
    # This is not a fallback or a new fixture denominator: both current and old full pins must match.
    app_stop_inverse = {
        'research/private_app_cpu/owned_workspace_app_v1.hpp': (
            [15128, '72a7dc81591ccf04c3b8fa9e6a8ac971ea5bc54e54b209d260da405efc99a3c7', '8f719aeeef47b0525c8c5ead74ca872251c47412', 'd87de8ea75386e7e64a9c71dff27e09f22bbee65d4755c68c48269fb894a0406'], [
                [12427, 599, 'd961dfcb3fee24677a294b36ac6cea259dc30a449da3b3646a1c6c005ca36aea', '202020202020202020202020666f72283b3b297b0a20202020202020202020202020202020636f6e7374206175746f20696e7075743d696f2e7265616428293b0a20202020202020202020202020202020696628696e7075742e6b696e643d3d526561644b696e643a3a656f662626696e7075742e76616c75653d3d30552972657475726e20686f6c6428526561736f6e3a3a696e7075745f656f66293b0a20202020202020202020202020202020696628696e7075742e6b696e64213d526561644b696e643a3a627974652972657475726e20686f6c6428526561736f6e3a3a696e7075745f6572726f72293b0a'],
            ]),
        'research/private_app_cpu/owned_workspace_app_v1_tests.cpp': (
            [23760, '61305e1e8bf9194b82cd7a8e99d5e98f402dc2346f24c290f1ebdb196cc17ad3', 'b6efd6eb45efc6dbf0de14b32070b5b46ca8a94c', '5c9f7372b1a9d531ec9b9a9c859524a8653fa5726775c3c28875b53354d85959'], [
                [8879, 165, '493783c0763f021a85c54c121423489c564903c477b0b5cd641e9b93c3e03ca9', '202020207374643a3a73697a655f74206572726f725f61747b287374643a3a6e756d657269635f6c696d6974733c7374643a3a73697a655f743e3a3a6d61782928297d2c73686f72745f77726974657b7d2c6261645f666c7573687b7d3b0a'],
                [9044, 174, 'e23ae88beb1b4499a687aa36db99a8469b050cf2b821ddd096721e2beea6080a', '202020205b5b6e6f646973636172645d5d206170703a3a526561644279746520726561642829206e6f657863657074207b0a20202020202020202b2b72656164733b0a'],
                [20038, 3020, '49ebe39221149e5a0a3900ed378dbdf7fe55d3634f8f6c8ccfa05a9c52d94cf4', '7d202f2f206e616d6573706163650a696e74206d61696e2829207b'],
                [23234, 126, 'b6139094679998fa7cf00bcded644fa771140da1f682ecf9a0b34caf866019fe', '202020207072696d61727928293b6d6178696d756d28293b6661756c747328293b7072696d6172795f63726c6628293b62696e6172795f6661756c747328293b0a'],
                [23360, 398, '8e9962dac94f7755d125bc1ed1bdac2cde3933d03b4e1f4fc8a4e196d91726b0', '2020202028766f6964297374643a3a7072696e7466282252414d5f4150505f4f574e45445f574f524b53504143455f52302050415353207072696d617279436f6d6d616e64733d3130207072696d61727942797465733d323632206d6178436f6d6d616e64733d34206d617842797465733d3136333834206661756c74733d323020636865636b733d257a75206e61746976653d4e4f207265616c50726573737572653d4e4f2075736572446174613d4e4f2064656661756c743d554e4348414e4745445c6e222c636865636b73293b0a'],
            ]),
    }
    # Current pressure cancellation repair must not change the frozen
    # historical mixed workload byte origins. Exactly these three source roles
    # may be reversed in memory after full current-file admission; every
    # intermediate and restored historical full pin remains mandatory.
    pressure_history_inverse = {
        "research/private_app_cpu/common_block_store/win32_pressure_session_v1.cpp": (
            [11104,"42fe0c7f6689801a5853e89fbe2010128a18ffc819e545aab75538b6a2b31a82","cf40aa1cd2159d16c0e542ddaef7f703f953807e","ee61be516013b50041879475e1533dd371ca2c58dc9b4f68190396c836c9f2f8"],
            [11074,"d6e4178c6b29086ac7048704cf5b0970ad5f8eebf803cc257a5c67a0603eaf31","9f9d743c6627050141810ce25477b17b73cfd5ca","71ca7be9b140291c77b037756319d46f6c723fab3ed296dc1c22abd0678d660a"], [
                (8163, 113, "aae1177dff88fc46466b4403d1bc525d4edbc5bd3409380a932f6ff53c1c97b9", "2020202069662873746f707065642873746f70292972657475726e207b5374617475733a3a63616e63656c6c65647d3b0a20202020636f6e7374207374643a3a75696e7436345f7420626567696e3d3a3a4765745469636b436f756e74363428293b", [11074,"d6e4178c6b29086ac7048704cf5b0970ad5f8eebf803cc257a5c67a0603eaf31","9f9d743c6627050141810ce25477b17b73cfd5ca","71ca7be9b140291c77b037756319d46f6c723fab3ed296dc1c22abd0678d660a"], [11089,"77f5e28e762c1c3a30d612212d6b4e838a059db7d81e4723a651653ef76df6cf","d86cef4340331d91a7235adf23af21b2afd5b74f","e24574f0613b17c94628ff75a6b71dc1e11b3e8c31a6966ba0e69fa272ffeba0"]),
                (10380, 111, "3291956fb3da14a9d549ebf8b69b972c21d2b0a0574cdc668d923df1f2f1f39d", "2020202069662873746f707065642873746f70292972657475726e207b5374617475733a3a63616e63656c6c65647d3b0a20202020636f6e7374207374643a3a75696e7436345f74206e6f773d3a3a4765745469636b436f756e74363428293b", [11089,"77f5e28e762c1c3a30d612212d6b4e838a059db7d81e4723a651653ef76df6cf","d86cef4340331d91a7235adf23af21b2afd5b74f","e24574f0613b17c94628ff75a6b71dc1e11b3e8c31a6966ba0e69fa272ffeba0"], [11104,"42fe0c7f6689801a5853e89fbe2010128a18ffc819e545aab75538b6a2b31a82","cf40aa1cd2159d16c0e542ddaef7f703f953807e","ee61be516013b50041879475e1533dd371ca2c58dc9b4f68190396c836c9f2f8"]),
            ]),
        "research/private_app_cpu/volatile_sparse_volume_r0_tests.cpp": (
            [117776,"3e1ce3783c628413a521012f2d8e82655863d405dd69f6c0f7e3bdb008fedc10","2c88d4ff1c336391ccfce3725b39108f1ac565ea","eb609632094cb5ad4f36548aa47f8b35e33197bce6445c6dadd6c2c463bf3e9a"],
            [107387,"284f48828ba6c82c3f7595161df13bafe0c112ac656a2bc495cdcec76f80d16a","6814db433b7b5fa47221104cf80631d03b41819f","aa45d77441633a72711fb4fa4be4a17916d62fa5d513fe034c9c4f3ccce3d36d"], [
                (82, 171, "a4b4541c9e27c23a2985fe4a018730ce3fde9ae5664c78a3ea7f6f2c63521c00", "23696e636c7564652022766f6c6174696c655f7370617273655f766f6c756d655f72302e687070220a", [107387,"284f48828ba6c82c3f7595161df13bafe0c112ac656a2bc495cdcec76f80d16a","6814db433b7b5fa47221104cf80631d03b41819f","aa45d77441633a72711fb4fa4be4a17916d62fa5d513fe034c9c4f3ccce3d36d"], [107517,"9f301bd37bfa586de76c5eadf345cdd03872f188fd95bd20619e301ff83eb4b2","579cac0028016b3fd398ee91a7efeadcc3c9bbf3","18b5ac7a52959d111d6d0e285dbb7a16a6698748d1ccb9622b8a28244cf28d34"]),
                (107028, 10346, "12b96f0e19b54afb2c7221687b2fff8ecb23e3e1b13bc24ba1628dd6d0f51ae8", "7d202f2f206e616d6573706163650a696e74206d61696e28297b0a2020202072756e5f726f777328293b72756e5f7468726573686f6c647328293b72756e5f73657175656e636528293b", [107517,"9f301bd37bfa586de76c5eadf345cdd03872f188fd95bd20619e301ff83eb4b2","579cac0028016b3fd398ee91a7efeadcc3c9bbf3","18b5ac7a52959d111d6d0e285dbb7a16a6698748d1ccb9622b8a28244cf28d34"], [117789,"3e0ae26cbc89f08effebb0c6159b97e52ca0905177790afc34a41d9793e8a54c","d0b24bbf7f144a331681d6a52ae3faae0c52882e","e3b46576c3be25b2576ba64cc842b31866956d603868acfaa1f31fa58729dc81"]),
                (117699, 114, "4482613820067fd6c5779ee8dbd3e3dd637751ef8a80ea58ee7914c6e4767103", "202020202020202020202020203c3c22206e61746976653d4e4f207265616c50726573737572653d4e4f206d6f756e743d4e4f2064656661756c743d554e4348414e4745445c6e223b", [117789,"3e0ae26cbc89f08effebb0c6159b97e52ca0905177790afc34a41d9793e8a54c","d0b24bbf7f144a331681d6a52ae3faae0c52882e","e3b46576c3be25b2576ba64cc842b31866956d603868acfaa1f31fa58729dc81"], [117830,"de1aac267a62c0084a413ae89b28257f63a57748035b831c6bc0efd16775f90a","c96c185fab1ef1cd2f3baa3abe2169b68ae12a5f","a108159f42a6da552850abc5dd6667e5b412b4d591214909521b2e3e5815d0c9"]),
                (109703, 105, "e587599bcb93d72b2620fdd8c13e76c977abf1efff4f743cf79441aee1a1a93a", "202020207374643a3a61727261793c7374643a3a61746f6d69635f626f6f6c2c38553e2073746f70737b7d3b0a202020207374643a3a73697a655f74206e6578747b7d3b", [117830,"de1aac267a62c0084a413ae89b28257f63a57748035b831c6bc0efd16775f90a","c96c185fab1ef1cd2f3baa3abe2169b68ae12a5f","a108159f42a6da552850abc5dd6667e5b412b4d591214909521b2e3e5815d0c9"], [117867,"b60b03fc0028b1b86074edf33ac9668b89548e1bc38595b4df0cac5ebc02e5d1","4bb1c15276749705ec0e6747ddf5d0a42e1e7d12","ab80f02ffab78698bad2893a09bb35bfb3fb0d0836275c990f310f910a863dab"]),
                (110851, 242, "3559c110a3f3f39a6ffec1adedbee31a0ca5426d2bf37358f46b652737f09389", "2020202020202020636f6e737420626f6f6c207265717565737465643d616374696f6e213d413a3a6e6f726d616c2626616374696f6e213d413a3a73616d706c655f666f726765643b0a20202020202020206e6565642873746f702e6c6f6164287374643a3a6d656d6f72795f6f726465725f7365715f637374293d3d7265717565737465642c226e6577206d6f6e6f746f6e652073746f7020726573756c7422293b0a2020202020202020666f72287374643a3a73697a655f7420693d30553b693c672e6e6578743b2b2b692969662826672e73746f70735b695d213d2673746f702626672e73746f70735b695d2e6c6f6164287374643a3a6d656d6f72795f6f726465725f7365715f63737429290a2020202020202020202020206e65656428672e73746f70735b695d2e6c6f6164287374643a3a6d656d6f72795f6f726465725f7365715f637374292c226e6577206561726c6965722073746f70206e6f7420726573657422293b", [117867,"b60b03fc0028b1b86074edf33ac9668b89548e1bc38595b4df0cac5ebc02e5d1","4bb1c15276749705ec0e6747ddf5d0a42e1e7d12","ab80f02ffab78698bad2893a09bb35bfb3fb0d0836275c990f310f910a863dab"], [117746,"5e14a57aa3bdd9a0740c8dae57e2a901c7a5d6967fc7865b81855322f5e9e5ec","9b3079ddc4eae41562c9861d97d14f6e94444501","5acd5de11af5d211876f427018f5a16f13e492c9ea87bf3893a52f49b6466150"]),
                (113212, 89, "cdfcba158f7be2f83cff49c3131e1796a75cb2ae7fa9e0453daf168af5450732", "666f7228636f6e7374206175746f20616374696f6e3a7b413a3a73616d706c655f73746f702c413a3a7469636b5f73746f707d297b0a20202020202020206f75742e66696c6c2863616e617279293b", [117746,"5e14a57aa3bdd9a0740c8dae57e2a901c7a5d6967fc7865b81855322f5e9e5ec","9b3079ddc4eae41562c9861d97d14f6e94444501","5acd5de11af5d211876f427018f5a16f13e492c9ea87bf3893a52f49b6466150"], [117756,"34c355d8a325668eb6e85853938826bba1b23e644a607bf1896895732494fbe2","18932ae2b085b5ff053583a74d8ec50b45bb5c69","51c6bd6b757064a82c27ada6c18f2ef3c424fd69a6a69bdf366c8b7de3082cf0"]),
                (114662, 96, "89bee0ce0a69c7739e54bbf7bec4e0c1820f5375ff4aadf723122a15ab937431", "666f7228636f6e7374206175746f20616374696f6e3a7b413a3a73616d706c655f73746f702c413a3a7469636b5f73746f707d297b0a20202020202020206175746f262066726573683d6e65775f677261706828293b", [117756,"34c355d8a325668eb6e85853938826bba1b23e644a607bf1896895732494fbe2","18932ae2b085b5ff053583a74d8ec50b45bb5c69","51c6bd6b757064a82c27ada6c18f2ef3c424fd69a6a69bdf366c8b7de3082cf0"], [117766,"a7682901d8260b020f1fa89a9e90ec08621cc8cf1064d881c3239b037991621f","25fb477658db3d502d589cb6c7bf09740c4fe567","b9d108a112ef0b98b206969182823eaa22ace534c5620ce729567bd4b092e8f6"]),
                (115353, 102, "5e073c64c0fb77bbaa49a3a3eb7bd5ffaef26d9ae61341fa4241de2675058f97", "666f7228636f6e7374206175746f20616374696f6e3a7b413a3a73616d706c655f666f726765642c413a3a7469636b5f7061796c6f61642c413a3a73616d706c655f737461727465642c413a3a7469636b5f737461727465647d297b", [117766,"a7682901d8260b020f1fa89a9e90ec08621cc8cf1064d881c3239b037991621f","25fb477658db3d502d589cb6c7bf09740c4fe567","b9d108a112ef0b98b206969182823eaa22ace534c5620ce729567bd4b092e8f6"], [117776,"3e1ce3783c628413a521012f2d8e82655863d405dd69f6c0f7e3bdb008fedc10","2c88d4ff1c336391ccfce3725b39108f1ac565ea","eb609632094cb5ad4f36548aa47f8b35e33197bce6445c6dadd6c2c463bf3e9a"]),
            ]),
        "research/private_app_cpu/volatile_sparse_volume_common_helpers_r0.hpp": (
            [22383,"4546bc4086741af096292dd3f249a934a9a371b0987feb3c219e5f1f21402dd2","3ae6b8535c165cab42f24bc1a9d9b3cea13b5f70","a6b1e75e9316628e16e84277a2e8cdeda5c6f8d5190b0c2399aba7b9ec3a6920"],
            [21854,"148096433c9b27e8ef6937c52f50c0ffd66343e9f8c12e28f87dcdfa5cfa364a","d2047e75ea657812c1d7e0b9ad09e6853a039c23","c138dfd17c2b796caa3396a78a54c7e783e287a134c16ff3ace1a9a27df104b7"], [
                (6542, 314, "844295d3ba5a720234ad16b67809a9495120f1d70c749f952b31833e25a2e8fb", "20202020202020206966286c6173745f73616d706c655f2e756e6365727461696e213d6e3a3a556e6365727461696e3a3a6e6f6e652972657475726e20686f6c6428293b0a20202020202020206966286c6173745f73616d706c655f2e737461747573213d6e3a3a5374617475733a3a6f62736572766564297b", [21854,"148096433c9b27e8ef6937c52f50c0ffd66343e9f8c12e28f87dcdfa5cfa364a","d2047e75ea657812c1d7e0b9ad09e6853a039c23","c138dfd17c2b796caa3396a78a54c7e783e287a134c16ff3ace1a9a27df104b7"], [22046,"fb3511883d41badc7ba9c7a93d0b230292156c9e32969fa7129123e95e8c3ba4","7979f4c06d9ddedd22ab27eb5e873c8e34e3e914","8a8df047ecb1907814ae53cff9b88caceb760d8bc1cd72327c5148e35a85bd34"]),
                (7497, 451, "06e1e6993193bf02e08e9a876e38eb3e57d1982c36af70576dbacc4de2eb2bdb", "20202020202020206966286c6173745f7469636b5f2e756e6365727461696e213d6e3a3a556e6365727461696e3a3a6e6f6e652972657475726e20686f6c6428293b0a20202020202020206966286c6173745f7469636b5f2e737461747573213d6e3a3a5374617475733a3a7469636b297b", [22046,"fb3511883d41badc7ba9c7a93d0b230292156c9e32969fa7129123e95e8c3ba4","7979f4c06d9ddedd22ab27eb5e873c8e34e3e914","8a8df047ecb1907814ae53cff9b88caceb760d8bc1cd72327c5148e35a85bd34"], [22383,"4546bc4086741af096292dd3f249a934a9a371b0987feb3c219e5f1f21402dd2","3ae6b8535c165cab42f24bc1a9d9b3cea13b5f70","a6b1e75e9316628e16e84277a2e8cdeda5c6f8d5190b0c2399aba7b9ec3a6920"]),
            ]),
    }
    need(set(pressure_history_inverse) == {
        "research/private_app_cpu/common_block_store/win32_pressure_session_v1.cpp",
        "research/private_app_cpu/volatile_sparse_volume_r0_tests.cpp",
        "research/private_app_cpu/volatile_sparse_volume_common_helpers_r0.hpp",
    })
    def pressure_history_bytes(name, path, held):
        current, previous, spans = pressure_history_inverse[name]
        need(0 < current[0] <= MAX_SOURCE and 0 < previous[0] <= MAX_SOURCE)
        raw = exact_read(path, current, held)
        for offset, extent, digest, old_hex, old_full, new_full in reversed(spans):
            need(pin(raw) == new_full and 0 <= offset <= len(raw) and 0 < extent <= len(raw) - offset and
                 sha(raw[offset:offset + extent]).hex() == digest)
            raw = raw[:offset] + bytes.fromhex(old_hex) + raw[offset + extent:]
            need(pin(raw) == old_full)
        need(pin(raw) == previous)
        return raw

    held = []
    result = {}
    seen = set()
    for key, row in roles.items():
        name = row["path"]
        rel = pathlib.PurePosixPath(name)
        need(not rel.is_absolute() and rel.as_posix() == name and
             all(x not in ("", ".", "..") for x in rel.parts) and
             name not in seen and 0 < row["pin"][0] <= MAX_SOURCE)
        seen.add(name)
        if key in app_stop_inverse:
            current_pin, spans = app_stop_inverse[key]
            need(0 < current_pin[0] <= MAX_SOURCE)
            raw = exact_read(root.joinpath(*rel.parts), current_pin, held)
            for offset, extent, digest, old_hex in reversed(spans):
                need(0 <= offset <= len(raw) and 0 <= extent <= len(raw) - offset and
                     sha(raw[offset:offset + extent]).hex() == digest)
                raw = raw[:offset] + bytes.fromhex(old_hex) + raw[offset + extent:]
            need(pin(raw) == row["pin"])
            result[key] = raw
        elif key in pressure_history_inverse:
            need(key == name)
            raw = pressure_history_bytes(key, root.joinpath(*rel.parts), held)
            need(pin(raw) == row["pin"])
            result[key] = raw
        elif key == 'research/private_app_cpu/volatile_sparse_volume_r0.hpp':
            # Recover the exact pre-consolidation sparse text from the fixed current sibling.
            raw = exact_read(root.joinpath(*rel.parts), [12571, 'ba8f6f3df12dc5cb43c2f8a60aec2857d0f1cc2b09d55a44a5a4debb5153c518', 'baad6a1df1350d506e0ec7e614e36871259c1ff5', 'd38616550ec4671baadf7a03c60ea234592aad4ad8cccd2e93e91b3aa818f255'], held)
            helper_name = 'research/private_app_cpu/volatile_sparse_volume_common_helpers_r0.hpp'
            need(helper_name not in seen and all(r["path"] != helper_name for r in roles.values()))
            helper = pressure_history_bytes(helper_name, root.joinpath(*pathlib.PurePosixPath(helper_name).parts), held)
            need(pin(helper) == [21854, '148096433c9b27e8ef6937c52f50c0ffd66343e9f8c12e28f87dcdfa5cfa364a', 'd2047e75ea657812c1d7e0b9ad09e6853a039c23', 'c138dfd17c2b796caa3396a78a54c7e783e287a134c16ff3ace1a9a27df104b7'])
            need(0 < len(raw) <= MAX_SOURCE and 0 < len(helper) <= MAX_SOURCE)
            for offset, extent, start, end, old_digest, new_digest, next_pin in (
                (3498, 389, 874, 4963, '75c63cde26fc346df7cd63f8fb48e2c08b0be0b0b1d73b2bbfb005f7a1012897', 'd0ff940d4d0dac82600c4be56e9cc9b71b363781ae2fae7ab34a1a913f6e7b64', [16271, '26e2ef875569d48ba4fdea6915daa37c7ffea900426bcbf5e426371de49ecb40', 'baa330cfc42b8f0e24d26662a933e056e354fb5a', '1b0d0db3ee94ec0ca08f2bf135cb33b0021f30c8ffa0624ac583a19aa4ac207f']),
                (13422, 385, 5015, 14114, 'f3cccbd8168171f0898e1aa8a952f73ca062601a986d54345b1f45c113c8d3b0', 'f924321d1abc96e6975663f4f5c75ce319e0a24f59462b7c6b8a295e78f05612', [24985, 'ff0b2cf7a70c09fea788e402d508107f173c8e754682f75581f572a90b104573', '63a9e92f573c1a39ffc77aa6ced20b414558e8c2', 'ffe73b99e12ca7f4d5475bbab370e08139bf8fff31514ae4ddce42c914dde870']),
                (24337, 389, 14168, 21847, 'ee36148e930bb495b7687821663bdeefc80a9ec35115dae5a5a30a46cf2eae37', '10d11b396e1a9e9cf15de7f62e7dfe5ddfce445d57b55907492d7ce7829a5f9d', [32275, '83bfa2c27fc2a156b66cfe4779c8d703fb80b25b77e57ba742da271be835ac67', 'd6c094829bd107c7e56b94155bfd53dc56555a8c', 'cdc41854795a7989a5dc87b340954db6340709676e241064137cfe91143333cc']),
            ):
                need(0 <= offset <= len(raw) and 0 < extent <= len(raw) - offset and
                     0 <= start < end <= len(helper) and
                     sha(raw[offset:offset + extent]).hex() == old_digest and
                     sha(helper[start:end]).hex() == new_digest)
                raw = raw[:offset] + helper[start:end] + raw[offset + extent:]
                need(pin(raw) == next_pin)
            need(pin(raw) == row["pin"])
            result[key] = raw
        else:
            result[key] = exact_read(root.joinpath(*rel.parts), row["pin"], held)
    need(len(held) == 44 and len(seen) == len(result) == 43)
    need(sum(map(len, result.values())) == 770341)
    retire_exact(held)
    return result


def next32(x):
    x ^= (x << 13) & 0xFFFFFFFF
    x ^= x >> 17
    x ^= (x << 5) & 0xFFFFFFFF
    return x & 0xFFFFFFFF


def make_fixtures(roles, *, full):
    need(type(full) is bool)
    whole = bytearray(4 * PAGE)
    for name, offset, padding, padded_pin in AUTHORITY["layout"]:
        raw = roles[name] + bytes(padding)
        need(pin(raw) == padded_pin and 0 <= offset <= len(whole) - len(raw))
        whole[offset:offset + len(raw)] = raw
    pages = [bytes(whole[i:i + PAGE]) for i in range(0, len(whole), PAGE)]
    groups = {}
    for name, stratum, offset, used in AUTHORITY["heldout"]:
        group = groups.setdefault(stratum, bytearray())
        need(len(group) == offset and 0 < used <= len(roles[name]))
        group.extend(roles[name][:used])
    for name in ("common_cpu_block", "context_rank", "private_app_cpu"):
        group = groups[name]
        need(len(group) % PAGE == 0)
        pages.extend(bytes(group[i:i + PAGE]) for i in range(0, len(group), PAGE))
    heldout = b"".join(pages[4:12])
    need(len(heldout) == 8 * PAGE)
    pages.append(b"".join(sha(b"FLITZ-RAM-DISKSPD-R0/HIGH/" + struct.pack("<Q", i))
                          for i in range(PAGE // 32)))
    pages.append(bytes((((i % BLOCK) % 31) * 17 + 5) & 255 for i in range(PAGE)))
    need(len(pages) == 14 and all(pin(b) == q for b, q in zip(pages, AUTHORITY["pages"], strict=True)))
    initial = b"".join(pages) + bytes(2 * PAGE)
    shadow = bytearray(initial)
    rev = [1] * 8 + [2] * 6 + [0] * 2
    gen = 2
    raw = parent = child = 5
    flags = [1] * 307 + [0] * 717
    state = 0x6D2B79F5
    for i in range(1023, 0, -1):
        state = next32(state)
        j = state % (i + 1)
        flags[i], flags[j] = flags[j], flags[i]
    state = 0x1B873593
    schedule = bytearray()
    writes = bytearray()
    reads = bytearray()
    trace = bytearray()

    def meta():
        return b"".join(struct.pack("<BQ", int(bool(r)), r) +
                        (sha(shadow[i * PAGE:(i + 1) * PAGE]) if r else bytes(32))
                        for i, r in enumerate(rev))

    for i, op in enumerate(flags if full else flags[:128]):
        state = next32(state)
        index = state % 256
        offset = index * BLOCK
        page = offset // PAGE
        schedule.extend(struct.pack("<BI", op, index))
        old = bytes(shadow[offset:offset + BLOCK])
        before = gen
        present = bool(rev[page])
        kind = 0
        if op:
            kind = 1 + i % 3
            if kind == 1:
                seed = ((0x9E3779B9 * (index + 1)) ^ (0x85EBCA6B * (i + 2)) ^ 0xC2B2AE35) & 0xFFFFFFFF
                seed = seed or 1
                b = bytearray()
                for _ in range(BLOCK):
                    seed = next32(seed)
                    b.append(seed & 255)
            elif kind == 2:
                start = ((i * 73 + 19) % 128) * BLOCK
                b = bytearray(heldout[start:start + BLOCK])
                b[(i * 131 + 17) % BLOCK] ^= 1 + i % 255
            else:
                b = bytearray(old)
                for j in range(64):
                    b[(i * 17 + j * 61) % BLOCK] ^= 1 + (i + j * 13) % 255
            need(b != old and any(b))
            shadow[offset:offset + BLOCK] = b
            writes.extend(b)
            gen += 1
            rev[page] = gen
            sample = 1 + int(present)
            batch = int(present)
            apply, parent_only, prep, ranges, edit, publish, written, consumed = 1, 0, batch, batch, 1, 0, 0, sample
        else:
            b = old
            reads.extend(b)
            sample, batch = 1, int(present)
            apply, parent_only, prep, ranges, edit, publish, written, consumed = (
                0, int(not present), 0, batch, 0, 1, BLOCK, batch
            )
        raw += sample
        parent = raw
        if consumed:
            child = raw
        occupied = sum(bool(x) for x in rev)
        current = meta()
        trace.extend(struct.pack("<IBIQQQQQHI", i, op, offset, before, gen, raw,
                                 parent, child, occupied, occupied * PAGE) +
                     bytes((sample, sample, batch, apply, parent_only, sample, consumed,
                            prep, ranges, edit, publish, kind)) +
                     struct.pack("<IQ", written, rev[page]) + sha(b) +
                     (sha(shadow[page * PAGE:(page + 1) * PAGE]) if rev[page] else bytes(32)) + sha(current))
    if full:
        need(raw == parent == child == 1334 and gen == 309 and sum(bool(x) for x in rev) == 16)
        out = {
            "initial-1MiB.raw": initial,
            "schedule-1024.raw": bytes(schedule),
            "write-stream-1024.raw": bytes(writes),
            "read-stream-1024.raw": bytes(reads),
            "trace-1024.raw": bytes(trace),
            "full1024-final-1MiB.raw": bytes(shadow),
            "full1024-final-meta.raw": meta(),
        }
        expected = FULL_EXPECTED
        need(sum(map(len, out.values())) == 6476432)
    else:
        need(raw == parent == child == 174 and gen == 44 and sum(bool(x) for x in rev) == 15)
        out = {
            "initial-1MiB.raw": initial,
            "prefix128-schedule.raw": bytes(schedule),
            "prefix128-write-stream.raw": bytes(writes),
            "prefix128-read-stream.raw": bytes(reads),
            "prefix128-trace.raw": bytes(trace),
            "prefix128-final-1MiB.raw": bytes(shadow),
            "prefix128-final-meta.raw": meta(),
        }
        expected = AUTHORITY["expected"]
        need(sum(map(len, out.values())) == 2645136)
    need(out.keys() == expected.keys())
    for name, body in out.items():
        need(pin(body) == expected[name])
    return out


def direct_expected(*, full):
    need(type(full) is bool)
    expected = dict(FULL_EXPECTED if full else AUTHORITY["expected"])
    old_trace = "trace-1024.raw" if full else "prefix128-trace.raw"
    need(old_trace in expected)
    del expected[old_trace]
    if full:
        expected["direct-trace-1024.raw"] = DIRECT1024_TRACE_PIN
        expected["direct-read-flags-1024.raw"] = DIRECT1024_FLAGS_PIN
    else:
        expected["direct-trace-128.raw"] = DIRECT128_TRACE_PIN
        expected["direct-read-flags-128.raw"] = DIRECT128_FLAGS_PIN
    return expected


def direct_projection(old, *, full):
    need(type(full) is bool and type(old) is dict)
    expected = FULL_EXPECTED if full else AUTHORITY["expected"]
    need(old.keys() == expected.keys() and
         all(pin(body) == expected[name] for name, body in old.items()))
    count = 1024 if full else 128
    schedule_name = "schedule-1024.raw" if full else "prefix128-schedule.raw"
    trace_name = "trace-1024.raw" if full else "prefix128-trace.raw"
    schedule, trace = old[schedule_name], old[trace_name]
    need(len(schedule) == count * 5 and len(trace) == count * 175)
    changed = bytearray(trace)
    direct = bytearray(count)
    for ordinal in range(count):
        start = ordinal * 175
        row = trace[start:start + 175]
        got_ordinal, op, offset = struct.unpack_from("<IBI", row)
        wanted_op, block = struct.unpack_from("<BI", schedule, ordinal * 5)
        need(got_ordinal == ordinal and op == wanted_op and
             op in (0, 1) and offset == block * BLOCK and
             offset % BLOCK == 0 and 0 <= offset <= IMAGE - BLOCK)
        (sample, tick, batch, apply, parent_only, pc, cc, prep,
         ranges, edit, publish, kind) = row[55:67]
        written = struct.unpack_from("<I", row, 67)[0]
        if op == 0:
            need(sample == tick == pc == 1 and
                 apply == prep == edit == kind == 0 and publish == 1 and
                 written == BLOCK and batch == cc == ranges and
                 batch in (0, 1) and parent_only == 1 - batch)
            if batch == 1:
                direct[ordinal] = 1
                changed[start + 57] = 0
        else:
            need(written == 0 and sample == tick == pc == cc and
                 batch == prep == ranges and apply == edit == 1 and
                 publish == parent_only == 0 and kind in (1, 2, 3))
    need(sum(direct) == (706 if full else 77))
    out = dict(old)
    del out[trace_name]
    out[f"direct-trace-{count}.raw"] = bytes(changed)
    out[f"direct-read-flags-{count}.raw"] = bytes(direct)
    expected = direct_expected(full=full)
    need(out.keys() == expected.keys() and
         sum(map(len, out.values())) == (6477456 if full else 2645264) and
         all(pin(body) == expected[name] for name, body in out.items()))
    return out


def dir_identity(st):
    need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_uid == os.geteuid())
    return st.st_dev, st.st_ino, st.st_uid


def directory_at(parent, name):
    named = os.stat(name, dir_fd=parent, follow_symlinks=False)
    ident = dir_identity(named)
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    need(dir_identity(os.fstat(fd)) == ident)
    return fd, ident


def materialize(build, out, *, full, direct=False):
    need(type(full) is bool and type(direct) is bool and type(out) is dict)
    if direct:
        expected = direct_expected(full=full)
        output_name = DIRECT1024_OUTPUT_NAME if full else DIRECT128_OUTPUT_NAME
    else:
        expected = FULL_EXPECTED if full else AUTHORITY["expected"]
        output_name = FULL_OUTPUT_NAME if full else OUTPUT_NAME
    need(out.keys() == expected.keys() and all(pin(body) == expected[name] for name, body in out.items()))
    # All bodies verified before exact exclusive output directory creation.
    # Hold the exact build/output/data directory identities; every output
    # creation and read uses its owned directory fd, never a path fallback.
    # Any partial output remains untouched; no adoption or implicit cleanup.
    ordinary_directory(build)
    build_ident = dir_identity(os.lstat(build))
    build_fd = os.open(build, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    need(dir_identity(os.fstat(build_fd)) == build_ident)
    os.mkdir(output_name, 0o700, dir_fd=build_fd)
    dest_fd, dest_ident = directory_at(build_fd, output_name)
    os.mkdir("data", 0o700, dir_fd=dest_fd)
    data_fd, data_ident = directory_at(dest_fd, "data")
    for name, body in out.items():
        need(dir_identity(os.fstat(data_fd)) == data_ident)
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=data_fd)
        offset = 0
        attempts = 0
        cap = (len(body) + MAX_READ - 1) // MAX_READ + 8
        while offset < len(body):
            need(attempts < cap)
            ask = min(MAX_READ, len(body) - offset)
            attempts += 1
            got = os.write(fd, body[offset:offset + ask])
            need(type(got) is int and 0 < got <= ask)
            offset += got
        os.fchmod(fd, 0o400)
        held = os.fstat(fd)
        named = os.stat(name, dir_fd=data_fd, follow_symlinks=False)
        need(stat.S_ISREG(held.st_mode) and held.st_nlink == 1 and
             held.st_size == len(body) and leaf_mark(held) == leaf_mark(named))
        closed(fd)
        need(leaf_mark(os.stat(name, dir_fd=data_fd, follow_symlinks=False)) == leaf_mark(held))
    for name, body in out.items():
        need(dir_identity(os.fstat(data_fd)) == data_ident)
        named = os.stat(name, dir_fd=data_fd, follow_symlinks=False)
        need(stat.S_ISREG(named.st_mode) and named.st_nlink == 1 and named.st_size == len(body))
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=data_fd)
        need(leaf_mark(os.fstat(fd)) == leaf_mark(named))
        large = full and name == "read-stream-1024.raw"
        need(not large or len(body) == FULL_READ_STREAM_BYTES)
        got = read_pass(fd, len(body), full_read_stream=large)
        need(got == body and pin(got) == expected[name] and os.lseek(fd, 0, os.SEEK_SET) == 0)
        need(read_pass(fd, len(body), full_read_stream=large) == got and leaf_mark(os.fstat(fd)) == leaf_mark(named))
        need(leaf_mark(os.stat(name, dir_fd=data_fd, follow_symlinks=False)) == leaf_mark(named))
        closed(fd)
        need(leaf_mark(os.stat(name, dir_fd=data_fd, follow_symlinks=False)) == leaf_mark(named))
    need(sorted(os.listdir(data_fd)) == sorted(expected) == sorted(out))
    need(os.listdir(dest_fd) == ["data"])
    need(dir_identity(os.stat("data", dir_fd=dest_fd, follow_symlinks=False)) == data_ident)
    need(dir_identity(os.stat(output_name, dir_fd=build_fd, follow_symlinks=False)) == dest_ident)
    need(dir_identity(os.lstat(build)) == build_ident)
    os.fchmod(data_fd, 0o500)
    os.fchmod(dest_fd, 0o500)
    closed(data_fd)
    need(dir_identity(os.stat("data", dir_fd=dest_fd, follow_symlinks=False)) == data_ident)
    closed(dest_fd)
    need(dir_identity(os.stat(output_name, dir_fd=build_fd, follow_symlinks=False)) == dest_ident)
    closed(build_fd)
    ordinary_directory(build)
    need(dir_identity(os.lstat(build)) == build_ident)
    need(dir_identity(os.lstat(build / output_name)) == dest_ident)
    need(dir_identity(os.lstat(build / output_name / "data")) == data_ident)

def main():
    need(sys.implementation.name == "cpython" and
         (sys.version_info[:3] == (3, 12, 16) or
          (sys.version_info[:3] == (3, 13, 5) and sys.executable == "/usr/bin/python3.13")))
    need(sys.flags.isolated == 1 and sys.flags.no_site == 1 and
         sys.flags.dont_write_bytecode == 1 and sys.flags.optimize == 0)
    need(os.name == "posix" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_CLOEXEC")
         and hasattr(os, "O_DIRECTORY") and
         (len(sys.argv) == 3 or (len(sys.argv) == 4 and
          sys.argv[3] in ("--full1024", "--direct128", "--direct1024"))))
    mode = sys.argv[3] if len(sys.argv) == 4 else ""
    full = mode in ("--full1024", "--direct1024")
    direct = mode in ("--direct128", "--direct1024")
    root, build = map(pathlib.Path, sys.argv[1:3])
    need(str(root) == sys.argv[1] and str(build) == sys.argv[2] and
         root.is_absolute() and build.is_absolute() and
         not root.is_relative_to(build) and not build.is_relative_to(root))
    ordinary_directory(root)
    ordinary_directory(build)
    out = make_fixtures(source_bytes(root), full=full)
    if direct:
        out = direct_projection(out, full=full)
    materialize(build, out, full=full, direct=direct)
    if direct:
        if full:
            print("FLITZ_RAM_MIXED1024_DIRECT_FIXTURE_R0 PASS sourceRoles=43 sourceBytes=770341 files=8 "
                  "generatedBytes=6477456 native=NO mount=NO timing=NO")
        else:
            print("FLITZ_RAM_MIXED128_DIRECT_FIXTURE_R0 PASS sourceRoles=43 sourceBytes=770341 files=8 "
                  "generatedBytes=2645264 native=NO mount=NO timing=NO")
    elif full:
        print("FLITZ_RAM_MIXED1024_FIXTURE_R0 PASS sourceRoles=43 sourceBytes=770341 files=7 "
              "generatedBytes=6476432 native=NO mount=NO timing=NO")
    else:
        print("FLITZ_RAM_MIXED128_FIXTURE_R0 PASS sourceRoles=43 sourceBytes=770341 files=7 "
              "generatedBytes=2645136 native=NO mount=NO timing=NO")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Keep any unqualified descriptor or partial owned output untouched;
        # normal process termination is not a known resource cleanup claim.
        sys.exit(79)
