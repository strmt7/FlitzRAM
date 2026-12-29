// Original exact typed fixture literals from the separately frozen
// 64 base, five-control supplement, addref correction and one same-held
// contradiction supplement, with independent typed facts derived from raw.
#pragma once
#include "file_owner.hpp"
#include <array>
#include <cstddef>
#include <string_view>

namespace flitz::research::fixed2_file_owner::fixture {
struct HexBundle { std::string_view id, standard, attribute; };
struct GeometryCase {
    std::string_view name;
    bool root;
    HexBundle raw;
    std::string_view expected;
    bool valid;
    Facts facts;
};
struct PairCase {
    std::string_view name;
    HexBundle first, again;
    std::string_view expected;
};
struct CohortCase {
    std::string_view name;
    std::array<RoleIdentity, role_count> rows;
    std::size_t count;
    std::string_view expected;
};
enum class Fault {
    none,
    open_invalid,
    open_zero,
    open_unknown,
    pretransfer_refused,
    raw_close_unknown,
    safe_ctor_unknown,
    safe_ctor_wrong,
    stream_ctor_unknown,
    stream_wrong,
    addref_false,
    addref_unknown_false,
    addref_unknown_true,
    raw_mismatch,
    query_refused,
    query_unknown,
    repeat_changed,
    repeat_unknown,
    ref_release_unknown,
    dispose_unknown,
    dispose_not_closed,
    gate,
    root_close_2,
    root_close_0,
    root_query_unknown,
    same_held_id_contradiction
};
struct LifeExpected {
    std::string_view status, trace;
    bool held;
    std::string_view raw_owner, safe_owner, ref;
    std::uint32_t close_raw, managed_dispose;
};
struct LifeCase { std::string_view name; Fault fault; LifeExpected expected; };
inline constexpr std::array<GeometryCase, 27U> geometry{{
    GeometryCase{"leaf_sparse_accounting_not_physical",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},"METADATA_SINGLE",true,Facts{Identity{1234605616436508552ULL,Id{1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U}},2048ULL,4096ULL,1U,32U,false}},
    GeometryCase{"root_directory",true,HexBundle{"88776655443322111102030405060708090a0b0c0d0e0f10","000000000000000000000000000000000100000000010000","1000000000000000"},"METADATA_ROOT",true,Facts{Identity{1234605616436508552ULL,Id{17U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U}},0ULL,0ULL,1U,16U,true}},
    GeometryCase{"leaf_multilink_observed",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000300000000000000","2000000000000000"},"METADATA_MULTI",true,Facts{Identity{1234605616436508552ULL,Id{1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U}},2048ULL,4096ULL,3U,32U,false}},
    GeometryCase{"deletion_pending",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000001000000","2000000000000000"},"STANDARD_SHAPE",false,Facts{}},
    GeometryCase{"noncanonical_boolean",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000002000000","2000000000000000"},"STANDARD_SHAPE",false,Facts{}},
    GeometryCase{"leaf_directory_contradiction",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000010000","2000000000000000"},"STANDARD_SHAPE",false,Facts{}},
    GeometryCase{"root_not_directory",true,HexBundle{"88776655443322111102030405060708090a0b0c0d0e0f10","000000000000000000000000000000000100000000000000","1000000000000000"},"STANDARD_SHAPE",false,Facts{}},
    GeometryCase{"zero_links",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000000000000000000","2000000000000000"},"STANDARD_SHAPE",false,Facts{}},
    GeometryCase{"negative_allocation",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","ffffffffffffffff00100000000000000100000000000000","2000000000000000"},"STANDARD_SHAPE",false,Facts{}},
    GeometryCase{"negative_eof",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","0008000000000000ffffffffffffffff0100000000000000","2000000000000000"},"STANDARD_SHAPE",false,Facts{}},
    GeometryCase{"leaf_empty",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000000000000000000000000000000000100000000000000","2000000000000000"},"LEAF_EXTENT",false,Facts{}},
    GeometryCase{"leaf_cap",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000080000000000000008000000000000100000000000000","2000000000000000"},"METADATA_SINGLE",true,Facts{Identity{1234605616436508552ULL,Id{1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U}},8388608ULL,8388608ULL,1U,32U,false}},
    GeometryCase{"leaf_overcap",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","010080000000000001008000000000000100000000000000","2000000000000000"},"LEAF_EXTENT",false,Facts{}},
    GeometryCase{"leaf_reparse",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","200400000c0000a0"},"REPARSE",false,Facts{}},
    GeometryCase{"root_reparse",true,HexBundle{"88776655443322111102030405060708090a0b0c0d0e0f10","000000000000000000000000000000000100000000010000","10040000030000a0"},"REPARSE",false,Facts{}},
    GeometryCase{"leaf_attribute_directory",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","1000000000000000"},"ATTRIBUTE_SHAPE",false,Facts{}},
    GeometryCase{"root_attribute_file",true,HexBundle{"88776655443322111102030405060708090a0b0c0d0e0f10","000000000000000000000000000000000100000000010000","2000000000000000"},"ATTRIBUTE_SHAPE",false,Facts{}},
    GeometryCase{"undefined_tag_nonreparse_not_claimed",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","200000000c0000a0"},"METADATA_SINGLE",true,Facts{Identity{1234605616436508552ULL,Id{1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U}},2048ULL,4096ULL,1U,32U,false}},
    GeometryCase{"zero_volume",false,HexBundle{"00000000000000000102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},"FILEID_SHAPE",false,Facts{}},
    GeometryCase{"zero_128bit_id",false,HexBundle{"887766554433221100000000000000000000000000000000","000800000000000000100000000000000100000000000000","2000000000000000"},"FILEID_SHAPE",false,Facts{}},
    GeometryCase{"id_short",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f","000800000000000000100000000000000100000000000000","2000000000000000"},"EXTENT",false,Facts{}},
    GeometryCase{"id_long",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f1000","000800000000000000100000000000000100000000000000","2000000000000000"},"EXTENT",false,Facts{}},
    GeometryCase{"standard_short",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","0008000000000000001000000000000001000000000000","2000000000000000"},"EXTENT",false,Facts{}},
    GeometryCase{"standard_long",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","00080000000000000010000000000000010000000000000000","2000000000000000"},"EXTENT",false,Facts{}},
    GeometryCase{"attribute_short",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","20000000000000"},"EXTENT",false,Facts{}},
    GeometryCase{"attribute_long",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","200000000000000000"},"EXTENT",false,Facts{}},
    GeometryCase{"standard_padding_not_semantic",false,HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","00080000000000000010000000000000010000000000aabb","2000000000000000"},"METADATA_SINGLE",true,Facts{Identity{1234605616436508552ULL,Id{1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U}},2048ULL,4096ULL,1U,32U,false}}
}};
inline constexpr std::array<PairCase, 11U> pairs{{
    PairCase{"exact",HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},"SAME_TYPED"},
    PairCase{"changed_fileid",HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},HexBundle{"88776655443322111102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},"CHANGED"},
    PairCase{"changed_volume",HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},HexBundle{"89776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},"CHANGED"},
    PairCase{"changed_eof",HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000001100000000000000100000000000000","2000000000000000"},"CHANGED"},
    PairCase{"changed_links",HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000200000000000000","2000000000000000"},"CHANGED"},
    PairCase{"changed_allocation",HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","001000000000000000100000000000000100000000000000","2000000000000000"},"CHANGED"},
    PairCase{"changed_attributes",HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2100000000000000"},"CHANGED"},
    PairCase{"unused_reparse_tag_drift",HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","200000000c0000a0"},"SAME_TYPED_TAG_UNASSESSED"},
    PairCase{"reparse_repeat",HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","200400000c0000a0"},"REPEAT_REFUSED"},
    PairCase{"delete_pending_repeat",HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000001000000","2000000000000000"},"REPEAT_REFUSED"},
    PairCase{"standard_padding_drift",HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","000800000000000000100000000000000100000000000000","2000000000000000"},HexBundle{"88776655443322110102030405060708090a0b0c0d0e0f10","00080000000000000010000000000000010000000000aabb","2000000000000000"},"SAME_TYPED_PADDING_UNASSESSED"}
}};
inline constexpr std::array<CohortCase, 6U> cohorts{{
    CohortCase{"five_distinct_one_volume",std::array<RoleIdentity, role_count>{RoleIdentity{0U,Identity{1234605616436508552ULL,Id{1U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{1U,Identity{1234605616436508552ULL,Id{2U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{2U,Identity{1234605616436508552ULL,Id{3U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{3U,Identity{1234605616436508552ULL,Id{4U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},false},RoleIdentity{4U,Identity{1234605616436508552ULL,Id{5U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},false}},5U,"METADATA"},
    CohortCase{"two_leaf_alias",std::array<RoleIdentity, role_count>{RoleIdentity{0U,Identity{1234605616436508552ULL,Id{1U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{1U,Identity{1234605616436508552ULL,Id{2U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{2U,Identity{1234605616436508552ULL,Id{3U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{3U,Identity{1234605616436508552ULL,Id{4U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},false},RoleIdentity{4U,Identity{1234605616436508552ULL,Id{4U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},false}},5U,"IDENTITY_ALIAS"},
    CohortCase{"root_alias",std::array<RoleIdentity, role_count>{RoleIdentity{0U,Identity{1234605616436508552ULL,Id{1U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{1U,Identity{1234605616436508552ULL,Id{2U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{2U,Identity{1234605616436508552ULL,Id{2U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{3U,Identity{1234605616436508552ULL,Id{4U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},false},RoleIdentity{4U,Identity{1234605616436508552ULL,Id{5U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},false}},5U,"IDENTITY_ALIAS"},
    CohortCase{"different_volume",std::array<RoleIdentity, role_count>{RoleIdentity{0U,Identity{1234605616436508552ULL,Id{1U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{1U,Identity{1234605616436508552ULL,Id{2U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{2U,Identity{1234605616436508552ULL,Id{3U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{3U,Identity{1234605616436508552ULL,Id{4U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},false},RoleIdentity{4U,Identity{1234605616436508553ULL,Id{5U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},false}},5U,"VOLUME_CHANGED"},
    CohortCase{"missing_role",std::array<RoleIdentity, role_count>{RoleIdentity{0U,Identity{1234605616436508552ULL,Id{1U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{1U,Identity{1234605616436508552ULL,Id{2U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{2U,Identity{1234605616436508552ULL,Id{3U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{3U,Identity{1234605616436508552ULL,Id{4U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},false}},4U,"ROLE_COUNT"},
    CohortCase{"wrong_role_type",std::array<RoleIdentity, role_count>{RoleIdentity{0U,Identity{1234605616436508552ULL,Id{1U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{1U,Identity{1234605616436508552ULL,Id{2U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},true},RoleIdentity{2U,Identity{1234605616436508552ULL,Id{3U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},false},RoleIdentity{3U,Identity{1234605616436508552ULL,Id{4U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},false},RoleIdentity{4U,Identity{1234605616436508552ULL,Id{5U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U}},false}},5U,"ROLE_SHAPE"}
}};
inline constexpr std::array<LifeCase, 26U> lifecycle{{
    LifeCase{"leaf_known",Fault::none,LifeExpected{"METADATA","O H S + G Q R - D",false,"transferred","retired","none",0U,1U}},
    LifeCase{"open_invalid_known",Fault::open_invalid,LifeExpected{"OPEN_REFUSED","O",false,"none","none","none",0U,0U}},
    LifeCase{"open_zero_contradiction",Fault::open_zero,LifeExpected{"OPEN_UNKNOWN","O",true,"unknown","none","none",0U,0U}},
    LifeCase{"open_exception",Fault::open_unknown,LifeExpected{"OPEN_UNKNOWN","O",true,"unknown","none","none",0U,0U}},
    LifeCase{"before_transfer_known_refusal",Fault::pretransfer_refused,LifeExpected{"PRETRANSFER_REFUSED","O X",false,"retired","none","none",1U,0U}},
    LifeCase{"before_transfer_close_unknown",Fault::raw_close_unknown,LifeExpected{"RAW_CLOSE_UNKNOWN","O X",true,"unknown","none","none",0U,0U}},
    LifeCase{"safe_ctor_exception",Fault::safe_ctor_unknown,LifeExpected{"SAFE_CTOR_UNKNOWN","O H",true,"transfer_unknown","unknown","none",0U,0U}},
    LifeCase{"safe_ctor_return_contradiction",Fault::safe_ctor_wrong,LifeExpected{"SAFE_CTOR_UNKNOWN","O H",true,"transfer_unknown","unknown","none",0U,0U}},
    LifeCase{"stream_ctor_exception",Fault::stream_ctor_unknown,LifeExpected{"STREAM_CTOR_UNKNOWN","O H S",true,"transferred","unknown","none",0U,0U}},
    LifeCase{"stream_ctor_wrong_handle",Fault::stream_wrong,LifeExpected{"STREAM_CTOR_UNKNOWN","O H S",true,"transferred","unknown","none",0U,0U}},
    LifeCase{"addref_known_false",Fault::addref_false,LifeExpected{"ADDREF_UNKNOWN","O H S +",true,"transferred","owned","unknown",0U,0U}},
    LifeCase{"addref_exception_flag_false",Fault::addref_unknown_false,LifeExpected{"ADDREF_UNKNOWN","O H S +",true,"transferred","owned","unknown",0U,0U}},
    LifeCase{"addref_exception_flag_true",Fault::addref_unknown_true,LifeExpected{"ADDREF_UNKNOWN","O H S +",true,"transferred","owned","unknown",0U,0U}},
    LifeCase{"dangerous_raw_wrong",Fault::raw_mismatch,LifeExpected{"RAW_UNKNOWN","O H S + G",true,"transferred","owned","owned",0U,0U}},
    LifeCase{"query_known_failure",Fault::query_refused,LifeExpected{"QUERY_REFUSED","O H S + G Q - D",false,"transferred","retired","none",0U,1U}},
    LifeCase{"query_unknown",Fault::query_unknown,LifeExpected{"QUERY_UNKNOWN","O H S + G Q",true,"transferred","owned","owned",0U,0U}},
    LifeCase{"repeat_known_changed",Fault::repeat_changed,LifeExpected{"REPEAT_CHANGED","O H S + G Q R - D",false,"transferred","retired","none",0U,1U}},
    LifeCase{"repeat_unknown",Fault::repeat_unknown,LifeExpected{"REPEAT_UNKNOWN","O H S + G Q R",true,"transferred","owned","owned",0U,0U}},
    LifeCase{"release_unknown",Fault::ref_release_unknown,LifeExpected{"REF_RELEASE_UNKNOWN","O H S + G Q R -",true,"transferred","owned","unknown",0U,0U}},
    LifeCase{"dispose_exception",Fault::dispose_unknown,LifeExpected{"MANAGED_CLOSE_UNKNOWN","O H S + G Q R - D",true,"transferred","unknown","none",0U,0U}},
    LifeCase{"dispose_returns_handle_open",Fault::dispose_not_closed,LifeExpected{"MANAGED_CLOSE_UNKNOWN","O H S + G Q R - D",true,"transferred","unknown","none",0U,0U}},
    LifeCase{"declaration_gate_fail",Fault::gate,LifeExpected{"GATE_REFUSED","",false,"none","none","none",0U,0U}},
    LifeCase{"root_close_nonzero",Fault::root_close_2,LifeExpected{"METADATA_ROOT","O Q R X",false,"retired","none","none",1U,0U}},
    LifeCase{"root_close_zero",Fault::root_close_0,LifeExpected{"RAW_CLOSE_UNKNOWN","O Q R X",true,"unknown","none","none",0U,0U}},
    LifeCase{"root_query_unknown",Fault::root_query_unknown,LifeExpected{"QUERY_UNKNOWN","O Q",true,"owned","none","none",0U,0U}},
    LifeCase{"same_held_id_contradiction",Fault::same_held_id_contradiction,LifeExpected{"REPEAT_UNKNOWN","O H S + G Q R",true,"transferred","owned","owned",0U,0U}}
}};
} // namespace flitz::research::fixed2_file_owner::fixture
