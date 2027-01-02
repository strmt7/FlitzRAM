"""Fixed7 same-push ordinary43 independent hosted verification. Read-only authority and separate no-provider data verifier."""
import hashlib
import io
import json
import os
import re
import stat
import struct
import sys
import types
import zipfile
import zlib
import ssl
import resource
import subprocess
import select
import time
import importlib.machinery
import importlib.util
import unittest
import unittest.mock
from pathlib import Path, PurePosixPath

MIB=1024*1024
CAP=16*MIB
ORDINARY_CAPS={"coverage.lcov":64*MIB,"coverage.receipt.json":16*MIB,
               "coverage-inventory.json":16*MIB,"producer.json":16*MIB}
DURABLE_CAPS={"ordinary-index.json":MIB,"ordinary-source-inventory.json":CAP,
              "ordinary-line-union.json":CAP,"ordinary-line-union.receipt.json":CAP}
FIXED7_CAPS={"baseline-receipt.json":CAP}
NEXT_PARENT="f73355c0c9d02c902708dc1844c9bb186b6883d1"
REPO="strmt7/FlitzRAM"
REPO_ID=1519938174
PYTHON_ROLE_PATH="tools/ci/flitz_python_static_roles.json"
NAME=re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
SHA=re.compile(r"[0-9a-f]{64}\Z")
GIT=re.compile(r"[0-9a-f]{40}\Z")
ARTIFACT_LANE=re.compile(r"[a-z0-9][a-z0-9-]{0,62}\Z")
ARTIFACT_NAME=re.compile(r"flitz-(?:coverage-[a-z0-9][a-z0-9-]{0,62}|ram-ordinary-line-union|ram-fixed7-zero)-[1-9][0-9]{0,15}-1\Z")
MODULE_PINS={"flitz_ram_fixed7_hosted_authority":[31938,"4a44040151d1b28f8b8cc2d17719acf4eb56d43dc47973c3778a461e6ba55709","bfce9b7a5534dedd53b51de4604e7e013448c94c","ede78d01974ce4d447e7374e6da4eb368a4f4a732b12dda62ec719bee176a45b"],"test_flitz_ram_fixed7_hosted_authority":[26301,"ed7b107079b2cd341fea7ba8eeb26f68c7bf13af6356c8901ce0f94f13d0b71c","6e26166563f45182648c2a692bdf6451d050cd62","3e1f4e65bc017f6dbc440ac22aa8c7e7a4ddcf0131951a0dd6e1b2fd925da7b5"],"flitz_ram_fixed7_delta":[60064,"b29c35703eb0235f6df991a36b163147574a12be57bc256fc8f0b41c20919ee6","54b7ea5c20d641edd2010f7760b3e1734ee6c95f","b57c335aeca6c8b59b79e550cf75006c9b73718308d99e4b597fee4d5de400c9"],"test_flitz_ram_fixed7_delta":[50417,"80ebfe8edb8cb8aaed27f91d6ff6889dac3712c766adc3a80eeee773cd31d264","e14cc3b5ddd4399ccc9368a05af489f52f4ce824","34841836c4cafadbbfc00bf33c09fdf0d05a45ff0811037880fbf2c6012f28d6"],"test_flitz_ram_fixed7_hosted_owner":[22299,"94239c08e794898d9210376346e6e4f3db47a060a9150023f392c4c4565e3546","8307764dee5eba566fdb9f81ff8f0cf77559e432","f05ddd48f78d48c18924e31ac3fa0a5db82d2c792e33942a56e7a489c5c7cda8"],"flitz_coverage_produce":[127102,"3281fe3a56d9af514eb387183afb49d3f250e4e0ff8b40ad49e463119bfdc8a3","157734394ae822590ee02e898ab73f6cf74d43b9","5ed10de198a589598adccb93c529586119e0e83f5c3c75351b5b13a6580a9836"],"flitz_coverage_summary":[72510,"fb3093ea161c4ca7b88b3dfee96adb5f19392d106f9dd7df5bde97b382c7773f","bf574c149c10010f174f691cb4b62758688dc507","f902ca452bbff0bea8b2455db3e4c829e59673966ebf38ed4b782dde9f9d0426"],"flitz_coverage_validate":[71427,"7ff13c5f929988fd8059dd065061719b52ecc9ca0f6110ae739c32bb89582f5c","bfb26e971039d57b9b0049f8c626c248150cef59","40230b0fc36feb47cba9e208b054adc5ecba3868ffea46ff44e4cbd808936584"]}
CORE_NAMES=("flitz_coverage_produce","flitz_coverage_validate","flitz_coverage_summary",
            "flitz_ram_fixed7_delta","flitz_ram_fixed7_hosted_authority")
CONTROL_NAMES=("test_flitz_ram_fixed7_hosted_authority","test_flitz_ram_fixed7_delta","test_flitz_ram_fixed7_hosted_owner")
MODULE_NAMES=CORE_NAMES+CONTROL_NAMES
CONTROL_IDS={"test_flitz_ram_fixed7_hosted_authority":["test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_actor_numeric_identity_before_acceptance","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_ambiguous_framing_refuses_before_read","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_api_unapproved_role","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_body_length_deadline_and_encoding","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_bounded_body_exact_and_cap","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_campaign_deadline_before_any_contact","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_complete_source_and_45_artifact_composition","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_deadline_before_transport_and_shared_campaign_bound","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_duplicate_pilot_run_refused","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_durable_marker_exact_only","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_exact_application_framing_and_transport_positive","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_exact_published_hosts_not_wildcard","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_explicit_tls_and_proxy_environment_no_contact","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_invalid_full_roster_no_contact","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_json_duplicate_float_and_bool_are_distinct","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_known_not_terminal_no_log_or_retry","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_log_marker_missing_duplicate_reordered_and_bad_terminal","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_log_marker_source_echo_not_credited","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_malformed_header_defect_before_read_or_redirect","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_marker_role_counts_bounded","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_missing_artifact_wrong_head_and_duplicate_id","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_missing_native_build_and_foreign_lane","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_official_tree_component_and_directory_bound","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_official_tree_exact","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_official_tree_leaf_or_directory_drift","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_official_tree_path_and_mode_refusals","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_other_repository_or_actor","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_raw_log_line_bound","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_redirect_authorization_never_forwarded","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_redirect_foreign_no_successor_request","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_signed_url_only_approved_host_path_query","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_transport_role_before_connection","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_unexpected_response_close_stops_and_nonempty_redirect_refused","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_wrong_attempt_head_and_path","test_flitz_ram_fixed7_hosted_authority.TestHostedAuthority.test_wrong_selected_step"],"test_flitz_ram_fixed7_delta":["test_flitz_ram_fixed7_delta.Fixed7Controls.test_all_four_hlsl_roles_explicit_unassessed_no_shader_da","test_flitz_ram_fixed7_delta.Fixed7Controls.test_all_ordinary_job_authority_and_missing_row","test_flitz_ram_fixed7_delta.Fixed7Controls.test_archive_extra_file","test_flitz_ram_fixed7_delta.Fixed7Controls.test_archive_sole_member_and_all_markers","test_flitz_ram_fixed7_delta.Fixed7Controls.test_bad_archive_digest","test_flitz_ram_fixed7_delta.Fixed7Controls.test_bad_line_size","test_flitz_ram_fixed7_delta.Fixed7Controls.test_bad_terminal_marker","test_flitz_ram_fixed7_delta.Fixed7Controls.test_boolean_attempt_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_branch_duplicate_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_branch_positive_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_complete_43_archive_missing_duplicate_foreign","test_flitz_ram_fixed7_delta.Fixed7Controls.test_complete_43_distinct_global_job_and_artifact_ids","test_flitz_ram_fixed7_delta.Fixed7Controls.test_complete_43_exact_config_and_group_roster","test_flitz_ram_fixed7_delta.Fixed7Controls.test_complete_43_full_same_push_positive_composition","test_flitz_ram_fixed7_delta.Fixed7Controls.test_compressed_trailer_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_distinct_exact_event","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_cross_event_and_marker_refusal","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_distinct_summary_job_and_artifact","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_forged_receipt_and_matching_marker_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_full43_four_members_independent_rejoin","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_full_tracked_authority_refuses_missing_row","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_group_universe_mismatch_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_missing_extra_or_duplicate_member","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_mutated_union_valid_outer_pin_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_physical_central_extra_only_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_physical_gap_with_repaired_offsets_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_physical_local_extra_without_central_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_physical_local_name_mismatch_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_physical_prefix_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_physical_signed32_descriptor_positive","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_physical_signed_descriptor_magic_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_physical_zip64_extra_explicit_refusal","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_push_false_is_exact_bool","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_raw_deflate_overexpanded_prefix_crc_repinned_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_raw_deflate_tail_inside_repinned_extent_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_raw_deflate_truncated_stream_repinned_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_raw_index_roster_digest_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_raw_seekable_deflate_exact_positive","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_raw_tree_roster_digest_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_durable_zip_trailer_even_with_valid_outer_pin_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_empty_delta_never_upload","test_flitz_ram_fixed7_delta.Fixed7Controls.test_exact_embedding_and_no_ambiguous_duplicate","test_flitz_ram_fixed7_delta.Fixed7Controls.test_exact_repo_and_nonzero_event_identity","test_flitz_ram_fixed7_delta.Fixed7Controls.test_exact_source_roster","test_flitz_ram_fixed7_delta.Fixed7Controls.test_foreign_event_archive","test_flitz_ram_fixed7_delta.Fixed7Controls.test_incomplete_ordinary_lane_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_legacy_non_durable_composition_is_explicitly_unqualified","test_flitz_ram_fixed7_delta.Fixed7Controls.test_live_binding_invalid_pin_precedes_tree_contact","test_flitz_ram_fixed7_delta.Fixed7Controls.test_live_binding_rejects_replaced_workflow_or_tree","test_flitz_ram_fixed7_delta.Fixed7Controls.test_live_native_component_and_leaf_bounds","test_flitz_ram_fixed7_delta.Fixed7Controls.test_live_native_directory_cap","test_flitz_ram_fixed7_delta.Fixed7Controls.test_live_native_file_directory_collision_and_unknown_path","test_flitz_ram_fixed7_delta.Fixed7Controls.test_live_native_mixed_key_typed_before_sort","test_flitz_ram_fixed7_delta.Fixed7Controls.test_mmd_alias_not_reviewed","test_flitz_ram_fixed7_delta.Fixed7Controls.test_no_record_contradiction","test_flitz_ram_fixed7_delta.Fixed7Controls.test_numeric_boolean_natural_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_object_order","test_flitz_ram_fixed7_delta.Fixed7Controls.test_ordinary_overlap_preserves_all_original_data","test_flitz_ram_fixed7_delta.Fixed7Controls.test_receipt_finite_load_and_exact_numeric_path","test_flitz_ram_fixed7_delta.Fixed7Controls.test_receipt_totals_not_trusted","test_flitz_ram_fixed7_delta.Fixed7Controls.test_same_run_falsely_claimed","test_flitz_ram_fixed7_delta.Fixed7Controls.test_seven_receipt_and_full_roster","test_flitz_ram_fixed7_delta.Fixed7Controls.test_shader_receipt_or_ordinary_native_da_never_gets_fake_credit","test_flitz_ram_fixed7_delta.Fixed7Controls.test_source_body_mutation","test_flitz_ram_fixed7_delta.Fixed7Controls.test_stock_alias_divergence","test_flitz_ram_fixed7_delta.Fixed7Controls.test_unknown_group_refused","test_flitz_ram_fixed7_delta.Fixed7Controls.test_unmapped_role_fake_zero","test_flitz_ram_fixed7_delta.Fixed7Controls.test_wrong_image","test_flitz_ram_fixed7_delta.Fixed7Controls.test_wrong_role_native","test_flitz_ram_fixed7_delta.Fixed7Controls.test_wrong_role_source_identity"],"test_flitz_ram_fixed7_hosted_owner":["test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_authority_complete_45_and_distinct","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_capacity_exact_deadline_refusal_no_extra_sample","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_capacity_load_only_wait_and_unchanged_thresholds","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_complete_live_source_geometry_and_omissions","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_event_exact_positive_and_wrong_identity","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_exact_independent_absent_geometry_positive","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_exact_package_status_and_wrong_version","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_forged_summary_same_report_refused_before_publish","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_git_config_exact_allowlist","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_git_exact_command_roles_no_arbitrary","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_local_service_unique_not_root_or_other","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_mapped_runtime_identity_and_alternate","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_maps_close_error_never_retry_or_postclose_contact","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_maps_exact_known_close","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_maps_open_and_read_uncertainty_no_successor","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_maps_postclose_name_drift_sticky_unknown","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_maps_preopen_original_name_precedes_contact","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_maps_wrong_held_mark_refuses_before_read","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_nonempty_mapping_requires_exact_absent_rows_and_empty_delta","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_package_conffiles_bad_continuations_and_other_fields","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_package_conffiles_canonical_multiline","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_package_conffiles_header_and_complete_rows","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_package_critical_case_duplicate_and_continuation","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_package_md5_strict_rows","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_raw_archive_identity_before_parser","test_flitz_ram_fixed7_hosted_owner.HostedOwnerControls.test_stock_shape_nonwrite_and_link_scope"]}

class Refusal(ValueError):
    """Finite owner refusal label."""



def need(ok,reason):
    if not ok:
        raise Refusal(reason)



def digest(raw):
    return hashlib.sha256(raw).hexdigest()



def pin4(raw):
    need(type(raw) is bytes and len(raw)<=128*MIB,"owner-pin-bound")
    framed=b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw
    return [len(raw),digest(raw),hashlib.sha1(framed,usedforsecurity=False).hexdigest(),digest(framed)]



def wire(v):
    return json.dumps(v,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")+b"\n"



def pairs(items):
    out={}
    for k,v in items:
        need(k not in out,"owner-duplicate-json")
        out[k]=v
    return out



def json_object(raw,canonical=True):
    need(type(raw) is bytes and len(raw)<=CAP,"owner-json-bound")
    def invalid(_):
        raise Refusal("owner-json-number")
    def integer(t):
        need(len(t)<=21,"owner-json-integer")
        return int(t)
    obj=json.loads(raw.decode("ascii" if canonical else "utf-8","strict"),
                   object_pairs_hook=pairs,parse_constant=invalid,parse_float=invalid,parse_int=integer)
    if canonical:
        need(wire(obj)==raw,"owner-json-canonical")
    return obj



def exact_keys(obj,keys,label):
    need(type(obj) is dict and set(obj)==set(keys.split()),label)



def valid_sha(v):
    return type(v) is str and SHA.fullmatch(v) is not None and v!="0"*64



def valid_git(v):
    return type(v) is str and GIT.fullmatch(v) is not None and v!="0"*40



def valid_pin4(p):
    return type(p) is list and len(p)==4 and type(p[0]) is int and 0<=p[0]<=128*MIB and valid_sha(p[1]) and valid_git(p[2]) and valid_sha(p[3])



def physical_archive(archive, caps, archive_cap, expanded_cap):
    need((caps==ORDINARY_CAPS and archive_cap==128*MIB and expanded_cap==112*MIB) or
         (caps==DURABLE_CAPS and archive_cap==64*MIB and expanded_cap==64*MIB) or
         (caps==FIXED7_CAPS and archive_cap==CAP and expanded_cap==CAP),
         "owner-zip-fixed-family")
    # Fixed four-member non-ZIP64 physical container, checked before any
    # member decompression. No extras, comments, split, prefix or gaps.
    need(type(archive) is bytes and 22 <= len(archive) <= archive_cap, "owner-zip-archive-bound")
    tail=archive[-22:]
    magic,disk,cd_disk,local_count,total_count,cd_size,cd_start,comment=struct.unpack("<4s4H2LH",tail)
    cd_end=len(archive)-22
    need(magic==b"PK\x05\x06" and disk==cd_disk==comment==0
         and local_count==total_count==len(caps)
         and 0<cd_size<=65536 and cd_start+cd_size==cd_end,
         "owner-zip-archive-layout")
    records={};spans=[];pos=cd_start;total=0
    for _ in range(total_count):
        need(pos+46<=cd_end,"owner-zip-central-extent")
        (magic,made,needed,flags,method,mtime,mdate,crc,packed,size,
         name_n,extra_n,comment_n,disk0,internal,external,offset)=struct.unpack_from("<4s6H3I5H2I",archive,pos)
        need(magic==b"PK\x01\x02" and needed in (10,20)
             and method in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)
             and (method==zipfile.ZIP_STORED or needed==20)
             and flags & ~0x080E==0 and (method!=zipfile.ZIP_STORED or flags&6==0)
             and extra_n==comment_n==disk0==0
             and 0<name_n<=64 and pos+46+name_n<=cd_end
             and ((external>>16)&0o170000) in (0,0o100000)
             and external&0x18==0,"owner-zip-central-grammar")
        name=archive[pos+46:pos+46+name_n]
        need(name in tuple(v.encode("ascii") for v in caps) and name not in records,
             "owner-zip-archive-roster")
        cap=caps[name.decode("ascii")]
        need(0<size<=cap and 0<packed<=archive_cap
             and (method!=zipfile.ZIP_STORED or packed==size)
             and 0<=offset and offset+30+name_n<=cd_start,"owner-zip-central-member")
        total+=size;need(total<=expanded_cap,"owner-zip-members-total")
        (lm,ln,lf,lt,lmtime,lmdate,lc,lp,ls,lnam,lextra)=struct.unpack_from("<4s5H3I2H",archive,offset)
        need(lm==b"PK\x03\x04" and (ln,lf,lt,lmtime,lmdate)==(needed,flags,method,mtime,mdate)
             and lnam==name_n and lextra==0
             and archive[offset+30:offset+30+name_n]==name,"owner-zip-local-grammar")
        end=offset+30+name_n+packed
        need(end<=cd_start,"owner-zip-local-extent")
        if flags&8:
            need((lc,lp,ls) in ((0,0,0),(crc,packed,size)) and end+16<=cd_start
                 and struct.unpack_from("<4s3I",archive,end)==(b"PK\x07\x08",crc,packed,size),
                 "owner-zip-descriptor")
            end+=16
        else:
            need((lc,lp,ls)==(crc,packed,size),"owner-zip-local-sizes")
        spans.append((offset,end))
        records[name]=(offset,flags,method,crc,packed,size,external)
        pos+=46+name_n
    need(pos==cd_end and set(records)=={v.encode("ascii") for v in caps},
         "owner-zip-archive-roster")
    next_offset=0
    for offset,end in sorted(spans):
        need(offset==next_offset and end>offset,"owner-zip-local-contiguous")
        next_offset=end
    need(next_offset==cd_start,"owner-zip-local-contiguous")
    return records



def strict_archive(archive, caps, archive_cap, expanded_cap):
    try:
        physical=physical_archive(archive,caps,archive_cap,expanded_cap)
        with zipfile.ZipFile(io.BytesIO(archive),"r") as z:
            infos=z.infolist()
            need(len(infos)==len(caps)
                 and {x.filename for x in infos}==set(caps) and not z.comment,
                 "owner-zip-archive-roster")
            # Admit all parsed names and exact raw physical geometry before
            # reading any member. No normalized ZIP64 or extra-field fallback.
            for x in infos:
                need(x.orig_filename==x.filename and not x.is_dir() and not x.extra and not x.comment
                     and (x.header_offset,x.flag_bits,x.compress_type,x.CRC,x.compress_size,
                          x.file_size,x.external_attr)==physical[x.filename.encode("ascii")],
                     "owner-zip-normalized-physical-join")
            result={}
            for x in infos:
                offset,flags,method,crc,packed,size,external=physical[x.filename.encode("ascii")]
                start=offset+30+len(x.filename.encode("ascii"))
                payload=archive[start:start+packed]
                need(len(payload)==packed,"owner-zip-packed-extent")
                if method==zipfile.ZIP_STORED:
                    raw=payload
                    need(len(raw)==size,"owner-zip-member-stored")
                else:
                    # Independent raw DEFLATE, not ZipExtFile's potentially
                    # truncated size-prefix. Admit one exact complete stream.
                    try:
                        decoder=zlib.decompressobj(-15)
                        raw=decoder.decompress(payload,size+1)
                    except zlib.error as exc:
                        raise Refusal("owner-zip-member-deflate") from exc
                    need(len(raw)==size and decoder.eof and
                         decoder.unused_data==b"" and decoder.unconsumed_tail==b"",
                         "owner-zip-member-deflate")
                need(zlib.crc32(raw)&0xffffffff==crc,"owner-zip-member-crc")
                # The independently closed raw stream is authoritative.
                # Compare the standard reader only after exact raw admission.
                with z.open(x) as stream:
                    normal=stream.read(size+1)
                    need(normal==raw and stream.read(1)==b"","owner-zip-member-normalized")
                result[x.filename]=raw
        return result
    except Refusal:
        raise
    except (ValueError,TypeError,RuntimeError,zipfile.BadZipFile,zipfile.LargeZipFile,struct.error,zlib.error) as exc:
        raise Refusal("owner-zip-archive-grammar") from exc



def archive_controls():
    # Parameterization controls for the exact three families, not product
    # coverage. R0f's full exact physical stream controls run separately.
    def make(caps, signed=False, bad_extra=False):
        class NonSeekable(io.BytesIO):
            def seek(self,*args):
                raise io.UnsupportedOperation("invented")
            def seekable(self):
                return False
        b=NonSeekable() if signed else io.BytesIO()
        members={name:(name+"\n").encode("ascii") for name in caps}
        with zipfile.ZipFile(b,"w") as z:
            for i,(name,body) in enumerate(members.items()):
                info=zipfile.ZipInfo(name,date_time=(2020,1,1,0,0,0))
                info.external_attr=0o100400<<16
                info.compress_type=zipfile.ZIP_DEFLATED if signed or len(caps)>1 else zipfile.ZIP_STORED
                if bad_extra and i==0:
                    info.extra=struct.pack("<HHQQ",1,16,len(body),len(body))
                z.writestr(info,body)
        return b.getvalue(),members
    def refusal(fn,label):
        try:
            fn()
        except Refusal as exc:
            need(str(exc)==label,"owner-zip-control-reason")
            return
        raise Refusal("owner-zip-control-missing-refusal")
    od,om=make(ORDINARY_CAPS)
    du,dm=make(DURABLE_CAPS,True)
    fx,fm=make(FIXED7_CAPS)
    need(strict_archive(od,ORDINARY_CAPS,128*MIB,112*MIB)==om,"owner-zip-control-ordinary")
    need(strict_archive(du,DURABLE_CAPS,64*MIB,64*MIB)==dm,"owner-zip-control-durable-signed")
    need(strict_archive(fx,FIXED7_CAPS,CAP,CAP)==fm,"owner-zip-control-fixed7-stored")
    refusal(lambda:strict_archive(od,FIXED7_CAPS,CAP,CAP),"owner-zip-archive-layout")
    refusal(lambda:strict_archive(du,ORDINARY_CAPS,128*MIB,112*MIB),"owner-zip-archive-roster")
    evil,_=make(ORDINARY_CAPS,bad_extra=True)
    refusal(lambda:strict_archive(evil,ORDINARY_CAPS,128*MIB,112*MIB),"owner-zip-central-grammar")
    return 6



def mark(info):
    return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,
            info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)



def directory_identity(info):
    return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_nlink)



def checked_prebody(expected,fd_mark,reader):
    need(fd_mark()==expected,"owner-immediate-prebody-original-fd")
    return reader()



def ordinary_birth_geometry(info,uid):
    return type(info) is tuple and len(info)==9 and all(type(n) is int for n in info) and            stat.S_ISREG(info[2]) and stat.S_IMODE(info[2])==0o600 and            info[3]==uid and info[5]==1 and info[6]==0



def checked_output_birth(birth,named,repeated,uid,writer):
    need(ordinary_birth_geometry(birth,uid) and birth==named==repeated,
         "owner-output-before-first-byte-birth")
    return writer()



def unique_file_pairs(marks):
    pairs=[(m[0],m[1]) for m in marks]
    need(len(pairs)==len(set(pairs)),"owner-distinct-file-identity")
    return set(pairs)



def known_return(call):
    # SystemExit is a failure even if its requested code is zero. Only
    # the explicit normal return from main may be turned into natural 0.
    try:
        rc=call()
    except SystemExit as exc:
        raise Refusal("owner-unexpected-system-exit") from exc
    need(type(rc) is int and rc==0,"owner-explicit-main-success")
    return rc



def bounded_names(values,cap):
    rows=[]
    for name in values:
        # Refuse the first excess observed entry, not after reading a
        # successor. No body/entry attribute reads at this boundary.
        need(len(rows)<cap and type(name) is str and NAME.fullmatch(name) is not None,
             "owner-roster-bound")
        rows.append(name)
    need(len(rows)==len(set(rows)),"owner-roster-duplicate")
    return set(rows)



def boundary_controls():
    uid=1000
    original=(8,9,stat.S_IFREG|0o600,uid,1000,1,0,100,101)
    good=(8,10,stat.S_IFREG|0o600,uid,1000,1,0,100,101)
    linked=original[:5]+(2,)+original[6:]
    changed=original[:1]+(100,)+original[2:]
    def never():
        raise AssertionError("invented successor must not be contacted")
    def refuse(fn,label):
        try:
            fn()
        except Refusal as exc:
            need(str(exc)==label,"owner-boundary-control-reason")
            return
        raise Refusal("owner-boundary-control-missing-refusal")
    need(checked_output_birth(original,original,original,uid,lambda:"born")=="born",
         "owner-boundary-positive-birth")
    refuse(lambda:checked_output_birth(linked,linked,linked,uid,never),"owner-output-before-first-byte-birth")
    refuse(lambda:checked_output_birth(original,original,changed,uid,never),"owner-output-before-first-byte-birth")
    need(checked_prebody(original,lambda:original,lambda:b"owned")==b"owned",
         "owner-boundary-positive-prebody")
    refuse(lambda:checked_prebody(original,lambda:changed,never),"owner-immediate-prebody-original-fd")
    def wrong_exit():
        raise SystemExit(0)
    refuse(lambda:known_return(wrong_exit),"owner-unexpected-system-exit")
    need(known_return(lambda:0)==0 and unique_file_pairs([original,good])=={(8,9),(8,10)},
         "owner-boundary-positive-return-pairs")
    refuse(lambda:unique_file_pairs([original,linked]),"owner-distinct-file-identity")
    def excess():
        yield "one"
        yield "two"
        yield "excess"
        raise AssertionError("invented roster successor")
    refuse(lambda:bounded_names(excess(),2),"owner-roster-bound")
    return 9



def names_at(fd,cap):
    with os.scandir(fd) as scan:
        return bounded_names((item.name for item in scan),cap)



def bounded_read(fd,n,cap):
    need(type(n) is int and 0<=n<=cap,"owner-held-size-bound")
    os.lseek(fd,0,os.SEEK_SET)
    chunks=[];left=n
    while left:
        b=os.read(fd,min(left,65536))
        need(0<len(b)<=left,"owner-held-short-read")
        chunks.append(b);left-=len(b)
    need(os.read(fd,1)==b"","owner-held-eof")
    return b"".join(chunks)



# Fixed .41 hosted stock profile. The package database is a trusted-runner
# identity/consistency observation, not an installed-package signature proof.
PROFILE_IMAGE="20261220.41.1"
PY_VERSION="3.14.4-1ubuntu0.2"
SSL_VERSION="3.5.5-1ubuntu3.8"
CA_VERSION="20260816ubuntu0.26.04.2"
GIT_VERSION="1:2.56.1-0ppa1~ubuntu26.04.1"
ROLE_PACKAGES={
    "python3.14-minimal":PY_VERSION,"libpython3.14-minimal":PY_VERSION,
    "python3.14":PY_VERSION,"libpython3.14-stdlib":PY_VERSION,
    "libssl3t64":SSL_VERSION,"openssl":SSL_VERSION,"ca-certificates":CA_VERSION,
    "git":GIT_VERSION,"systemd":"259.9-0ubuntu0.1",
}
STOCK_CP=Path("/usr/bin/python3.14")
STOCK_GIT=Path("/usr/bin/git")
# Exact independently source-reviewed current ordinary .41 expected binary
# identities; the newly observed held file must still join these fresh.
STOCK_EXEC_SHA={
    STOCK_CP:"be9a2a5eada8c89c1c399fdfb8397179e877c20d8db0739c802f726d4d0e69fd",
    STOCK_GIT:"8fb7c4c2a0e5ec847626098c2a375ff01d6a9e5f81352e3ae56f30b41ec850cd",
}
STOCK_LIB=Path("/usr/lib/x86_64-linux-gnu")
STOCK_DYN=Path("/usr/lib/python3.14/lib-dynload")
STOCK_SSL=STOCK_LIB/"libssl.so.3"
STOCK_CRYPTO=STOCK_LIB/"libcrypto.so.3"
STOCK_MODULES={
    "_ssl":STOCK_DYN/"_ssl.cpython-314-x86_64-linux-gnu.so",
    "_hashlib":STOCK_DYN/"_hashlib.cpython-314-x86_64-linux-gnu.so",
    "zlib":STOCK_DYN/"zlib.cpython-314-x86_64-linux-gnu.so",
    "_socket":STOCK_DYN/"_socket.cpython-314-x86_64-linux-gnu.so",
}
STOCK_FILES={
    STOCK_CP:"python3.14-minimal",STOCK_GIT:"git",STOCK_SSL:"libssl3t64",
    STOCK_CRYPTO:"libssl3t64",**{p:"libpython3.14-stdlib" for p in STOCK_MODULES.values()},
}
STOCK_CA=Path("/etc/ssl/certs/ca-certificates.crt")
STOCK_RESOLVER=Path("/etc/resolv.conf")
STOCK_STUB=Path("/run/systemd/resolve/stub-resolv.conf")
STOCK_STATUS=Path("/var/lib/dpkg/status")


def installed_package_rows(raw):
    need(type(raw) is bytes and 0<len(raw)<=32*MIB and raw.endswith(b"\n")
         and b"\r" not in raw and b"\0" not in raw,"stock-package-status-extent")
    critical={"package","architecture","status","version","multi-arch"}
    records={};sections=raw.decode("utf-8","strict").split("\n\n")
    need(len(sections)<=16384,"stock-package-status-count")
    for section in sections:
        if not section.strip("\n"):continue
        fields={};current=None;conffiles=set()
        for line in section.removesuffix("\n").split("\n"):
            need(0<len(line)<=65536,"stock-package-status-line")
            if line.startswith((" ","\t")):
                need(current is not None and current not in critical,"stock-package-critical-continuation")
                if current=="conffiles":
                    # dpkg 1.23.7 emits an empty canonical Conffiles header,
                    # then one leading space, absolute path, MD5, and optional
                    # status flags in this exact order. No path is contacted.
                    match=re.fullmatch(r" (/[!-~](?:[ -~]*[!-~])?) ([0-9a-f]{32})"
                                       r"(?: obsolete)?(?: remove-on-upgrade)?",line)
                    need(match is not None,"stock-package-conffile-row")
                    name=match.group(1)
                    need(len(conffiles)<65536,"stock-package-conffile-count")
                    need(name not in conffiles,"stock-package-conffile-duplicate")
                    conffiles.add(name)
                continue
            if current=="conffiles":
                need(bool(conffiles),"stock-package-conffile-empty")
            key,sep,value=line.partition(":")
            need(sep==":" and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*",key) is not None,
                 "stock-package-field-name")
            current=key.casefold()
            need(current not in fields,"stock-package-field-duplicate")
            if current=="conffiles":
                need(key=="Conffiles" and value=="","stock-package-conffile-header")
                fields[current]=""
            else:
                need(value.startswith(" "),"stock-package-field-value")
                fields[current]=value[1:]
        if current=="conffiles":
            need(bool(conffiles),"stock-package-conffile-empty")
        name=fields.get("package");arch=fields.get("architecture")
        need(type(name) is str and type(arch) is str and
             re.fullmatch(r"[a-z0-9][a-z0-9+.-]*",name) is not None and
             re.fullmatch(r"[a-z0-9][a-z0-9-]*",arch) is not None,"stock-package-role")
        key=(name,arch)
        need(key not in records,"stock-package-duplicate")
        records[key]=fields
    out={}
    for name,version in ROLE_PACKAGES.items():
        arch="all" if name=="ca-certificates" else "amd64"
        row=records.get((name,arch))
        need(type(row) is dict and row.get("status")=="install ok installed" and
             row.get("version")==version and row.get("multi-arch") in (None,"same","foreign","allowed","no"),
             "stock-package-version")
        # No wildcard selection of other distro builds or architecture roles.
        out[name]=(arch,version,row.get("multi-arch"))
    return out


def package_md5_rows(raw):
    need(type(raw) is bytes and 0<len(raw)<=4*MIB and raw.endswith(b"\n")
         and b"\r" not in raw and b"\0" not in raw,"stock-package-md5-extent")
    rows={}
    for line in raw[:-1].split(b"\n"):
        m=re.fullmatch(rb"([0-9a-f]{32})  ([-A-Za-z0-9_+.@]+(?:/[-A-Za-z0-9_+.@]+)*)",line)
        need(m is not None and len(rows)<32768,"stock-package-md5-grammar")
        name=m.group(2).decode("ascii");need(name not in rows and
             all(x not in (".","..") for x in name.split("/")),"stock-package-md5-name")
        rows[name]=m.group(1).decode("ascii")
    return rows


def local_service_identity(passwd,group):
    def records(raw,width):
        need(type(raw) is bytes and 0<len(raw)<=65536 and raw.endswith(b"\n")
             and b"\r" not in raw and b"\0" not in raw,"stock-service-account-file")
        rows=[x.split(b":") for x in raw[:-1].split(b"\n")]
        need(0<len(rows)<=2048 and all(len(x)==width and x[0] for x in rows),
             "stock-service-account-geometry")
        return rows
    def number(x):
        need(re.fullmatch(rb"(?:0|[1-9][0-9]{0,9})",x) is not None,"stock-service-account-number")
        n=int(x);need(n<2**32-1,"stock-service-account-number")
        return n
    users=records(passwd,7);groups=records(group,4)
    u=[r for r in users if r[0]==b"systemd-resolve"]
    g=[r for r in groups if r[0]==b"systemd-resolve"]
    need(len(u)==len(g)==1,"stock-service-account-unique")
    uid,gid=number(u[0][2]),number(u[0][3])
    # Deliberately only original service UID/GID profile; no root/uplink fallback.
    # This is freshly established from .41 local metadata, not .36 evidence.
    need((uid,gid)==(989,989) and number(g[0][2])==gid and
         sum(number(r[2])==uid for r in users)==1 and
         sum(number(r[2])==gid for r in groups)==1,"stock-service-account-profile")
    return uid,gid


def stock_shape(m,directory,owners,cap=None,hardlink=False):
    need(type(m) is tuple and len(m)==9 and all(type(x) is int and x>=0 for x in m)
         and m[0]>0 and m[1]>0 and (m[3],m[4]) in owners and not m[2]&0o7022,
         "stock-role-mark")
    if directory:
        need(stat.S_ISDIR(m[2]) and m[5]>0,"stock-directory-shape")
    else:
        need(stat.S_ISREG(m[2]) and (1<=m[5]<=128 if hardlink else m[5]==1) and type(cap) is int and
             0<m[6]<=cap,"stock-file-shape")


def exact_stock_exec(path,observed):
    need(path in STOCK_EXEC_SHA and valid_sha(observed) and observed==STOCK_EXEC_SHA[path],
         "stock-exact-reviewed-executable")
    return True


def tls_environment():
    denied={"ssl_cert_file","ssl_cert_dir","sslkeylogfile","pythonhttpsverify",
            "requests_ca_bundle","curl_ca_bundle","openssl_conf","openssl_modules",
            "ld_preload","ld_library_path","ld_audit","pythonpath","pythonhome",
            "http_proxy","https_proxy","all_proxy","no_proxy"}
    need(not any(k.casefold() in denied for k in os.environ),"stock-tls-environment")


def cert_store(ca):
    tls_environment()
    need(type(ca) is bytes and 0<len(ca)<=2*MIB and b"\0" not in ca and b"\r" not in ca,
         "stock-ca-extent")
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=ca.decode("ascii","strict"))
    subjects=context.get_ca_certs();der=context.get_ca_certs(binary_form=True)
    stats=context.cert_store_stats()
    need(type(subjects) is list and type(der) is list and
         1<=len(subjects)==len(der)==stats["x509_ca"]==stats["x509"]<=512
         and stats["crl"]==0 and len(set(der))==len(der),"stock-ca-roster")
    for cert in subjects:
        need(type(cert) is dict and type(cert.get("subject")) is tuple,"stock-ca-subject")
        names=[v for rdn in cert["subject"] for field,v in rdn if field=="commonName"]
        need(all(type(v) is str for v in names),"stock-ca-common-name")
        for value in names:
            normalized=value.casefold().replace("\u2013","-").replace("\u2014","-")
            need(normalized not in ("emsign root tls ca - g3","aaa certificate services",
                                    "comodo aaa certificate services"),"stock-ca-revoked-root")
    need(context.check_hostname is True and context.verify_mode==ssl.CERT_REQUIRED and
         context.keylog_filename is None,"stock-tls-context")
    return context,len(der)


def mapped_stock(raw,expected):
    need(type(raw) is bytes and 0<len(raw)<=MIB and raw.endswith(b"\n")
         and b"\0" not in raw and type(expected) is dict,"stock-maps-extent")
    observed={p:set() for p in expected}
    count=0
    for line in raw[:-1].split(b"\n"):
        count+=1;need(count<=8192 and len(line)<=4096,"stock-maps-row-cap")
        parts=line.split(None,5)
        need(len(parts) in (5,6),"stock-maps-row")
        if len(parts)!=6:continue
        path=parts[5].decode("utf-8","strict")
        if path not in expected:
            # No deleted/alternate mapping bearing a fixed role basename.
            need(not any(path.rsplit("/",1)[-1].removesuffix(" (deleted)")==Path(p).name
                         for p in expected),"stock-maps-alternate")
            continue
        dev,inode=parts[3:5];fields=dev.split(b":")
        need(len(fields)==2 and all(re.fullmatch(rb"[0-9a-fA-F]{1,16}",x) for x in fields)
             and re.fullmatch(rb"[1-9][0-9]{0,20}",inode) is not None,
             "stock-maps-identity-wire")
        m=expected[path];need((int(fields[0],16),int(fields[1],16),int(inode))==
                              (os.major(m[0]),os.minor(m[0]),m[1]),"stock-maps-original-file")
        observed[path].add(parts[1])
    need(all(b"r-xp" in values for values in observed.values()),"stock-maps-executable-roster")
    return True


DIR_OPEN=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
FILE_OPEN=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
OWNER_UID=os.geteuid()
OWNER_GID=os.getegid()
PHASE="BOOTSTRAP"
MUTATED=False
CONTACTED=False
WRITE_ROLE=None
GIT_LAUNCH=None
AUDIT_MODE="CLOSED"
NET_ROLE=None


class HeldPaths:
    """Root-first lexical custody of a finite selected path graph.

    Ancestors outside a privately owned intake retain stable directory
    identity (not unrelated mtime); admitted intake directories retain
    complete original mark and exact names. This is a trusted-host join,
    not an atomic guarantee against another same-UID process.
    """
    def __init__(self):
        self.dirs={};self.files={};self.pairs=set();self.rosters={}
        path=Path("/")
        before=mark(os.lstat(path))
        stock_shape(before,True,{(0,0)})
        fd=os.open(path,DIR_OPEN)
        try:need(mark(os.fstat(fd))==before==mark(os.lstat(path)),"held-root-birth")
        except BaseException:raise Unknown("held-root-birth-unknown") from None
        self.dirs[path]=(fd,before,False)

    def ancestor(self,path):
        need(type(path) is type(Path("/")) and path.is_absolute() and
             1<=len(path.parts)<=32 and all(x not in (".","..") for x in path.parts[1:]),
             "held-absolute-path")
        for p in reversed(path.parents):
            self.dir_join_one(p)

    def dir_join_one(self,p):
        fd,m,full=self.dirs[p]
        named=mark(os.lstat(p)) if p==Path("/") else mark(os.stat(
            p.name,dir_fd=self.dirs[p.parent][0],follow_symlinks=False))
        same=lambda x:x if full else x[:5]
        need(same(named)==same(m),"held-directory-original-name")
        need(same(mark(os.fstat(fd)))==same(m),"held-directory-original-fd")
        if p in self.rosters:
            cap,expected=self.rosters[p]
            need(names_at(fd,cap)==expected,"held-directory-original-roster")

    def directory(self,path,owners,*,full=False):
        if path in self.dirs:
            self.ancestor(path);self.dir_join_one(path)
            fd,m,oldfull=self.dirs[path]
            stock_shape(m,True,owners)
            if full and not oldfull:
                now=mark(os.fstat(fd));need(mark(os.stat(path.name,dir_fd=self.dirs[path.parent][0],
                                      follow_symlinks=False))==now and now[:5]==m[:5],"held-directory-full-bind")
                self.dirs[path]=(fd,now,True)
            return self.dirs[path]
        need(path!=Path("/") and path.parent in self.dirs and len(self.dirs)<192,
             "held-directory-parent")
        self.ancestor(path)
        pfd=self.dirs[path.parent][0]
        m=mark(os.stat(path.name,dir_fd=pfd,follow_symlinks=False))
        stock_shape(m,True,owners)
        fd=os.open(path.name,DIR_OPEN,dir_fd=pfd)
        try:
            self.ancestor(path)
            need(m==mark(os.fstat(fd))==mark(os.stat(path.name,dir_fd=pfd,follow_symlinks=False)),
                 "held-directory-birth")
        except BaseException:raise Unknown("held-directory-birth-unknown") from None
        self.dirs[path]=(fd,m,full)
        return self.dirs[path]

    def chain(self,path,owners):
        for p in reversed(path.parents):
            self.directory(p,owners)
        return self.directory(path,owners)

    def roster(self,p,expected,cap):
        self.ancestor(p);self.dir_join_one(p)
        fd,m,full=self.dirs[p]
        need(full and type(expected) is set and len(expected)<=cap and
             names_at(fd,cap)==expected,"held-directory-admission-roster")
        self.rosters[p]=(cap,set(expected))
        self.ancestor(p);self.dir_join_one(p)

    def admit(self,path,owners,cap,*,expected_size=None,hardlink=False):
        need(path not in self.files and path.parent in self.dirs and len(self.files)<192,
             "held-file-new-role")
        self.ancestor(path);pfd=self.dirs[path.parent][0]
        m=mark(os.stat(path.name,dir_fd=pfd,follow_symlinks=False))
        stock_shape(m,False,owners,cap,hardlink)
        need(expected_size is None or (type(expected_size) is int and m[6]==expected_size),
             "held-file-expected-size")
        pair=m[:2];need(pair not in self.pairs,"held-file-distinct")
        fd=os.open(path.name,FILE_OPEN,dir_fd=pfd)
        try:
            self.ancestor(path)
            need(m==mark(os.stat(path.name,dir_fd=pfd,follow_symlinks=False))==mark(os.fstat(fd)),
                 "held-file-birth")
        except BaseException:raise Unknown("held-file-birth-unknown") from None
        self.files[path]=(fd,m,cap,None);self.pairs.add(pair)
        return m

    def before(self,path):
        self.ancestor(path)
        fd,m,cap,pin=self.files[path]
        named=mark(os.stat(path.name,dir_fd=self.dirs[path.parent][0],follow_symlinks=False))
        need(named==m,"held-file-original-name")
        need(mark(os.fstat(fd))==m,"held-file-original-fd")
        return fd,m,cap,pin

    def body(self,path,*,expected_pin=None):
        fd,m,cap,old_pin=self.before(path)
        need(mark(os.fstat(fd))==m,"held-file-immediate-fd")
        raw=bounded_read(fd,m[6],cap)
        self.before(path);got=pin4(raw)
        need((old_pin is None or old_pin==got) and (expected_pin is None or expected_pin==got),
             "held-file-original-content")
        self.files[path]=(fd,m,cap,got)
        return raw

    def read_new(self,path,owners,cap,*,expected_pin=None,hardlink=False):
        self.chain(path.parent,{(0,0),(OWNER_UID,OWNER_GID),*owners})
        self.admit(path,owners,cap,expected_size=expected_pin[0] if expected_pin else None,hardlink=hardlink)
        return self.body(path,expected_pin=expected_pin)

    def rejoin(self,*,bodies=False):
        for p in self.dirs:
            self.ancestor(p);self.dir_join_one(p)
        for p,(_,_,_,pin) in tuple(self.files.items()):
            self.before(p)
            if bodies and pin is not None:self.body(p,expected_pin=pin)

    def retire(self):
        self.rejoin()
        for p in reversed(tuple(self.files)):
            fd,m,cap,pin=self.before(p)
            os.close(fd)
            self.ancestor(p)
            need(mark(os.stat(p.name,dir_fd=self.dirs[p.parent][0],follow_symlinks=False))==m,
                 "held-file-postclose")
            del self.files[p]
        for p in reversed(tuple(self.dirs)):
            self.ancestor(p);self.dir_join_one(p);fd,m,full=self.dirs[p]
            os.close(fd)
            named=mark(os.lstat(p)) if p==Path("/") else mark(os.stat(
                p.name,dir_fd=self.dirs[p.parent][0],follow_symlinks=False))
            need((named if full else named[:5])==(m if full else m[:5]),"held-directory-postclose")
            del self.dirs[p]


def read_maps_once(expected,named,opener,held,reader,closer):
    """Own only this one generated /proc maps descriptor; no body on drift."""
    need(named()==expected,"stock-maps-original-preopen")
    fd=None;known_fd=False;close_attempted=False
    try:
        # Even an ambiguous open failure cannot become a known HOLD.
        fd=opener()
        need(type(fd) is int and 3<=fd<256,"stock-maps-fd-shape")
        known_fd=True
        def join():
            need(named()==expected and held(fd)==expected,"stock-maps-original-held")
        pieces=[];size=0
        while True:
            join()
            bound=min(65536,MIB+1-size)
            part=reader(fd,bound)
            need(type(part) is bytes and len(part)<=bound,"stock-maps-read-shape")
            if not part:break
            pieces.append(part);size+=len(part);need(size<=MIB,"stock-maps-cap")
        join()
        close_attempted=True
        closer(fd)
        fd=None
        need(named()==expected,"stock-maps-postclose")
        return b"".join(pieces)
    except BaseException:
        # A known-birth descriptor receives at most one close, even when
        # validation/read failed. No source successor or close retry.
        if known_fd and not close_attempted:
            close_attempted=True
            try:closer(fd)
            except BaseException:pass
        raise Unknown("stock-maps-unknown") from None


class HostedStock:
    """Source-only planned standard Ubuntu26 .41 fixed stock/TLS gate."""
    def __init__(self,held):
        self.held=held;self.alias=None;self.service=None
        self.packages=None;self.libraries={};self.cert_count=None
        self.context=None

    def stock_bytes(self,path,cap,*,hardlink=False):
        for p in reversed(path.parents):
            self.held.directory(p,{(0,0)})
        self.held.admit(path,{(0,0)},cap,hardlink=hardlink)
        need(os.access in os.supports_effective_ids and os.access in os.supports_follow_symlinks
             and not os.access(path,os.W_OK,effective_ids=True,follow_symlinks=False),
             "stock-effective-nonwrite")
        self.held.before(path)
        return self.held.body(path)

    def resolver_rejoin(self, canonical=True):
        m,link=self.alias
        h=self.held
        h.ancestor(STOCK_RESOLVER);fd=h.dirs[STOCK_RESOLVER.parent][0]
        at=lambda:mark(os.stat(STOCK_RESOLVER.name,dir_fd=fd,follow_symlinks=False))
        need(at()==m and os.readlink(STOCK_RESOLVER.name,dir_fd=fd)==link,"stock-resolver-alias")
        h.ancestor(STOCK_RESOLVER);need(at()==m,"stock-resolver-original-alias")
        if canonical:
            h.before(STOCK_STUB)
            need(STOCK_RESOLVER.resolve(strict=True)==STOCK_STUB,"stock-resolver-canonical")
            h.ancestor(STOCK_RESOLVER);need(at()==m and os.readlink(
                 STOCK_RESOLVER.name,dir_fd=fd)==link,"stock-resolver-alias-post")
            h.before(STOCK_STUB)

    def resolver(self):
        h=self.held
        passwd=self.stock_bytes(Path("/etc/passwd"),65536)
        group=self.stock_bytes(Path("/etc/group"),65536)
        self.service=local_service_identity(passwd,group)
        for p in reversed(STOCK_STUB.parent.parents):
            h.directory(p,{(0,0)})
        _,dm,_=h.directory(STOCK_STUB.parent,{self.service})
        need(stat.S_IMODE(dm[2])==0o755 and dm[5]==2,"stock-resolver-service-directory")
        h.ancestor(STOCK_RESOLVER);fd=h.dirs[STOCK_RESOLVER.parent][0]
        m=mark(os.stat(STOCK_RESOLVER.name,dir_fd=fd,follow_symlinks=False))
        need(stat.S_ISLNK(m[2]) and m[3:5]==(0,0) and m[5]==1 and 0<m[6]<=512,
             "stock-resolver-alias-shape")
        link=os.readlink(STOCK_RESOLVER.name,dir_fd=fd)
        need(link in ("../run/systemd/resolve/stub-resolv.conf",
                      "/run/systemd/resolve/stub-resolv.conf"),"stock-resolver-alias-target")
        self.alias=(m,link);self.resolver_rejoin(False)
        m=h.admit(STOCK_STUB,{self.service},65536)
        need(stat.S_IMODE(m[2])==0o644 and m[5]==1,"stock-resolver-stub-shape")
        self.resolver_rejoin()
        h.body(STOCK_STUB);self.resolver_rejoin()
        self.stock_bytes(Path("/etc/hosts"),65536)
        self.stock_bytes(Path("/etc/nsswitch.conf"),65536)

    def observe_maps(self):
        # /proc/<own PID>/maps only: generated proc extent is not st_size.
        h=self.held;p=Path("/proc")/str(os.getpid())
        h.directory(Path("/proc"),{(0,0)})
        h.directory(p,{(OWNER_UID,OWNER_GID)})
        h.ancestor(p/"maps");fd0=h.dirs[p][0]
        m=mark(os.stat("maps",dir_fd=fd0,follow_symlinks=False))
        need(stat.S_ISREG(m[2]) and m[3:5]==(OWNER_UID,OWNER_GID) and m[5]==1 and m[6]==0,
             "stock-maps-original-shape")
        def original_named():
            h.ancestor(p/"maps")
            return mark(os.stat("maps",dir_fd=fd0,follow_symlinks=False))
        raw=read_maps_once(m,original_named,lambda:os.open("maps",FILE_OPEN,dir_fd=fd0),
                           lambda fd:mark(os.fstat(fd)),os.read,os.close)
        need(mapped_stock(raw,self.libraries),"stock-maps-roster")

    def start(self):
        need(self.context is None and sys.executable==str(STOCK_CP)
             and sys.version_info[:3]==(3,14,4) and sys.flags.isolated==sys.flags.no_site==sys.flags.dont_write_bytecode==1
             and sys.flags.optimize==0 and sys.platform=="linux" and os.uname().machine=="x86_64"
             and os.environ.get("ImageVersion")==PROFILE_IMAGE and OWNER_UID!=0,"stock-runtime-profile")
        tls_environment()
        self.packages=installed_package_rows(self.stock_bytes(STOCK_STATUS,32*MIB))
        selected={}
        for package in sorted(set(STOCK_FILES.values())):
            arch,_,multi=self.packages[package]
            p=Path("/var/lib/dpkg/info")/(package+(":"+arch if multi=="same" else "")+".md5sums")
            selected[package]=package_md5_rows(self.stock_bytes(p,4*MIB))
        for p,package in STOCK_FILES.items():
            raw=self.stock_bytes(p,64*MIB,hardlink=True)
            need(selected[package].get(str(p)[1:])==hashlib.md5(raw,usedforsecurity=False).hexdigest(),
                 "stock-package-local-integrity")
            if p in STOCK_EXEC_SHA:
                exact_stock_exec(p,digest(raw))
            if p!=STOCK_GIT:self.libraries[str(p)]=self.held.files[p][1]
        for name,p in STOCK_MODULES.items():
            module=sys.modules.get(name)
            need(type(module) is types.ModuleType and getattr(module,"__file__",None)==str(p),
                 "stock-loaded-module-origin")
        need(ssl.OPENSSL_VERSION_INFO[:3]==(3,5,5),"stock-openssl-runtime")
        self.observe_maps()
        self.resolver()
        ca=self.stock_bytes(STOCK_CA,2*MIB)
        self.stock_bytes(Path("/etc/ssl/openssl.cnf"),MIB)
        self.context,self.cert_count=cert_store(ca)
        self.rejoin()
        return self.context

    def rejoin(self):
        need(self.context is not None and self.held.files[STOCK_CA][3] is not None,
             "stock-context-born")
        self.held.rejoin(bodies=True)
        self.resolver_rejoin()
        self.observe_maps()
        tls_environment()
        need(self.context.check_hostname is True and self.context.verify_mode==ssl.CERT_REQUIRED and
             self.context.keylog_filename is None and self.context.minimum_version==ssl.TLSVersion.TLSv1_2,
             "stock-context-original")

    def receipt(self):
        self.rejoin()
        return {"image":PROFILE_IMAGE,"python":"3.14.4","openssl":"3.5.5",
                "packageVersions":{p:v[1] for p,v in self.packages.items()},
                "selectedStockPin4":{str(p):self.held.files[p][3] for p in STOCK_FILES},
                "selectedStockMarks":{str(p):list(self.held.files[p][1]) for p in STOCK_FILES},
                "certificateBundlePin4":self.held.files[STOCK_CA][3],
                "certificateBundleMark":list(self.held.files[STOCK_CA][1]),
                "packageStatusPin4":self.held.files[STOCK_STATUS][3],
                "packageStatusMark":list(self.held.files[STOCK_STATUS][1]),
                "resolverStubPin4":self.held.files[STOCK_STUB][3],
                "resolverStubMark":list(self.held.files[STOCK_STUB][1]),
                "resolverAliasMark":list(self.alias[0]),
                "certificateCount":self.cert_count,"resolverKind":"exact-local-service-stub",
                "serviceUID":self.service[0],"serviceGID":self.service[1],
                "packageLocalMD5Consistency":True,"packageSignatureIndependentlyVerified":False,
                "sameEventRootNameFDCustody":True,"networkProfile":"DIRECT_NO_PROXY",
                "allVulnerabilitiesAbsent":False}


GIT_CONFIG_KEYS={
    ("core","repositoryformatversion"):{"0"},("core","filemode"):{"true"},
    ("core","bare"):{"false"},("core","logallrefupdates"):{"true"},
    ("core","autocrlf"):{"false"},("gc","auto"):{"0"},
    ("maintenance","auto"):{"false"},
    ('remote "origin"',"url"):{"https://github.com/strmt7/FlitzRAM","https://github.com/strmt7/FlitzRAM.git"},
    ('remote "origin"',"fetch"):{"+refs/heads/*:refs/remotes/origin/*"},
}
GIT_ABSENT=(".git/commondir",".git/config.worktree",".git/modules",".git/worktrees",
            ".git/info/attributes",".git/info/grafts",".git/objects/info/alternates",
            ".git/objects/info/http-alternates",".git/refs/replace")


def checkout_config(raw):
    need(type(raw) is bytes and 0<len(raw)<=65536 and raw.endswith(b"\n")
         and b"\r" not in raw and b"\0" not in raw,"git-config-extent")
    seen=set();section=None
    for line in raw.decode("ascii","strict").splitlines():
        if line=="":continue
        if line.startswith("["):
            need(line.endswith("]") and line[1:-1] in {x[0] for x in GIT_CONFIG_KEYS},
                 "git-config-section")
            section=line[1:-1];continue
        m=re.fullmatch(r"[ \t]+([A-Za-z][A-Za-z0-9]*)[ \t]*=[ \t]*(.+)",line)
        need(m is not None and section is not None,"git-config-field")
        key=(section,m.group(1).lower())
        need(key not in seen and key in GIT_CONFIG_KEYS and m.group(2) in GIT_CONFIG_KEYS[key],
             "git-config-exact-value")
        seen.add(key)
    need({("core","repositoryformatversion"),("core","bare"),('remote "origin"',"url")}<=seen,
         "git-config-required")
    return True


def git_argv_role(argv,head,input_bytes):
    need(type(argv) is list and 2<=len(argv)<=9 and all(type(x) is str for x in argv)
         and argv[0]==str(STOCK_GIT) and valid_git(head),"git-argv-shape")
    args=tuple(argv[1:])
    fixed={
        ("rev-parse","--show-object-format"):"FORMAT",
        ("rev-parse","HEAD"):"HEAD",
        ("rev-parse","HEAD^{tree}"):"TREE",
        ("ls-files","--stage","-z"):"INDEX",
        ("ls-files","--stage","-z","--","tools/ci/flitz_coverage_config.json"):"CONFIG_INDEX",
        ("ls-tree","-r","--full-tree","-z",head):"TREE_ROWS",
        ("rev-list","--parents","-n","1","HEAD"):"PARENT",
        ("--version",):"VERSION",
    }
    if args==("check-attr","--cached","-z","--stdin","text","eol"):
        need(type(input_bytes) is bytes and 0<len(input_bytes)<=MIB and input_bytes.endswith(b"\0"),
             "git-attrs-input")
        fields=input_bytes[:-1].split(b"\0")
        need(0<len(fields)<=1024 and all(re.fullmatch(
                rb"[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*",p) is not None and
                len(p)<=512 and all(c not in (b".",b"..") for c in p.split(b"/")) for p in fields)
             and fields==sorted(set(fields)),"git-attrs-roster")
        return "ATTRS"
    need(input_bytes is None and args in fixed,"git-argv-role")
    return fixed[args]


class GitReader:
    def __init__(self,root,held,stock,environment,head,parent):
        self.root=root;self.held=held;self.stock=stock;self.context_env=environment
        self.head=head;self.parent=parent;self.calls=[];self.active=False
        self.child_env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","LANG":"C.UTF-8","LC_ALL":"C.UTF-8",
                        "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_OPTIONAL_LOCKS":"0",
                        "GIT_NO_REPLACE_OBJECTS":"1","GIT_NO_LAZY_FETCH":"1","GIT_TERMINAL_PROMPT":"0",
                        "GIT_ALLOW_PROTOCOL":"","GIT_PROTOCOL_FROM_USER":"0",
                        "GIT_CONFIG_COUNT":"1","GIT_CONFIG_KEY_0":"protocol.allow","GIT_CONFIG_VALUE_0":"never"}
        own={(OWNER_UID,OWNER_GID)}
        for path in (root/".git",root/".git/info",root/".git/objects",
                     root/".git/objects/info",root/".git/refs"):
            held.directory(path,own,full=True)
        for tail,cap in (("config",65536),("HEAD",128),("index",MIB),("shallow",128)):
            path=root/".git"/tail
            held.admit(path,own,cap)
            raw=held.body(path)
            if tail=="config":checkout_config(raw)
            elif tail=="HEAD":need(raw==(head+"\n").encode(),"git-detached-head")
            elif tail=="shallow":need(raw==(parent+"\n").encode(),"git-exact-shallow-parent")
        self.rejoin()

    def absent(self,path):
        self.held.ancestor(path)
        try:os.stat(path.name,dir_fd=self.held.dirs[path.parent][0],follow_symlinks=False)
        except FileNotFoundError:return
        raise Refusal("git-foreign-auxiliary")

    def rejoin(self):
        self.held.rejoin()
        for name in GIT_ABSENT:self.absent(self.root/name)
        for tail in ("config","HEAD","index","shallow"):
            path=self.root/".git"/tail
            self.held.body(path,expected_pin=self.held.files[path][3])
        self.stock.rejoin()

    def tool(self,name):
        need(name=="git","git-only-direct-tool")
        self.stock.held.before(STOCK_GIT)
        return str(STOCK_GIT)

    def capture(self,argv,cwd,env,timeout=30,max_bytes=8*MIB,input_bytes=None):
        global GIT_LAUNCH,CONTACTED,PHASE
        role=git_argv_role(argv,self.head,input_bytes)
        need(type(cwd) is type(self.root) and cwd==self.root and type(env) is dict and env==self.context_env
             and type(timeout) is int and 1<=timeout<=30 and type(max_bytes) is int and
             0<max_bytes<=16*MIB and len(self.calls)<40 and not self.active and GIT_LAUNCH is None,
             "git-capture-original-context")
        self.rejoin();self.calls.append(role);self.active=True;CONTACTED=True
        PHASE="GIT_METADATA_"+role
        deadline=time.monotonic()+timeout
        try:
            GIT_LAUNCH=(str(STOCK_GIT),list(argv),str(self.root),dict(self.child_env))
            try:
                proc=subprocess.Popen(argv,executable=str(STOCK_GIT),cwd=str(self.root),
                    env=self.child_env,stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True,start_new_session=True)
            finally:GIT_LAUNCH=None
            pid=proc.pid
            need(type(pid) is int and pid>0 and proc.stdout is not None and proc.stderr is not None
                 and (proc.stdin is not None)==(input_bytes is not None),"git-child-born")
            streams={proc.stdout.fileno():("out",proc.stdout),proc.stderr.fileno():("err",proc.stderr)}
            need(len(streams)==2,"git-distinct-output-pipes")
            for fd in streams:os.set_blocking(fd,False)
            out=bytearray();err=bytearray();at=0
            inp=proc.stdin
            if inp is not None:
                fi=inp.fileno();need(fi not in streams,"git-distinct-input-pipe");os.set_blocking(fi,False)
            while streams or inp is not None:
                left=deadline-time.monotonic();need(left>0,"git-child-deadline")
                ready,writeable,_=select.select(tuple(streams),() if inp is None else (fi,),(),min(left,1.0))
                for fd in ready:
                    kind,stream=streams[fd];buf=out if kind=="out" else err
                    cap=min(max_bytes,2*MIB) if kind=="out" else 65536
                    block=os.read(fd,min(65536,cap+1-len(buf)))
                    if block:
                        buf.extend(block);need(len(buf)<=cap,"git-capture-cap")
                    else:
                        stream.close();del streams[fd]
                if writeable:
                    n=os.write(fi,input_bytes[at:at+65536])
                    need(type(n) is int and 0<n<=len(input_bytes)-at,"git-input-short")
                    at+=n
                    if at==len(input_bytes):inp.close();inp=None
            need(input_bytes is None or at==len(input_bytes),"git-input-exact")
            left=deadline-time.monotonic();need(left>0,"git-child-deadline")
            rc=proc.wait(timeout=left)
            need(type(rc) is int and 0<=rc<=255 and proc.pid==pid,"git-child-terminal")
            try:os.killpg(pid,0)
            except ProcessLookupError:pass
            else:raise Unknown("git-child-group-open")
            # Known terminal + dual EOF before interpreting capture or rejoining.
            self.rejoin();self.active=False
            need(rc==0 and err==b"","git-child-known-nonzero")
            return bytes(out)
        except BaseException as exc:
            if self.active:raise Unknown("git-child-terminal-or-custody-unknown") from None
            raise exc

    def parent_version(self):
        need(self.capture([str(STOCK_GIT),"--version"],self.root,self.context_env,max_bytes=128)==
             b"git version 2.56.1\n","stock-git-version")
        need(self.capture([str(STOCK_GIT),"rev-list","--parents","-n","1","HEAD"],
                          self.root,self.context_env,max_bytes=256)==
             (self.head+" "+self.parent+"\n").encode("ascii"),"git-current-parent")


def with_ordinary_source(produce,ordinary,reader,environment,previous=None):
    original=(produce.tool,produce.command_capture)
    tool,capture=reader.tool,reader.capture
    need(not reader.active and callable(original[0]) and callable(original[1]),"git-adapter-original")
    produce.tool=tool;produce.command_capture=capture
    try:
        if previous is None:
            result=ordinary.context(environment,durable=True)
        else:
            ctx,ch,en,dis,inv,maintained,groups,universe,event_raw,root,root_mark=previous
            ordinary.durable_current_source(environment,ctx,ch,inv,universe,event_raw,root,root_mark)
            result=previous
        reader.rejoin()
        need(produce.tool is tool and produce.command_capture is capture and not reader.active,
             "git-adapter-identity")
    finally:
        # Restore exact original registry functions even if unknown; this
        # retirement performs no new host contact, and no successor runs.
        produce.tool,produce.command_capture=original
        need(produce.tool is original[0] and produce.command_capture is original[1],"git-adapter-restore")
    return result


class Unknown(RuntimeError):
    """Unknown lifecycle: no further authority, body or successor."""


class FixedLoader(importlib.machinery.SourceFileLoader):
    def __init__(self,name,path,raw,pin,held,record_birth):
        super().__init__(name,str(path))
        self.fixed_name=name;self.fixed_path=path;self.fixed_raw=raw;self.fixed_pin=pin
        self.held=held;self.born_code=None;self.record_birth=record_birth
    def get_data(self,path):
        raise Refusal("hosted-loader-path-fallback")
    def set_data(self,path,data,*,_mode=0o666):
        raise Refusal("hosted-loader-cache-write")
    def get_code(self,fullname):
        need(fullname==self.fixed_name and self.name==fullname and self.path==str(self.fixed_path)
             and pin4(self.fixed_raw)==self.fixed_pin and self.born_code is None,
             "hosted-loader-literal-identity")
        _,_,_,prior=self.held.before(self.fixed_path)
        need(prior==self.fixed_pin,"hosted-loader-original-source")
        self.born_code=self.source_to_code(self.fixed_raw,str(self.fixed_path))
        need(type(self.born_code) is types.CodeType and self.born_code.co_filename==str(self.fixed_path),
             "hosted-loader-code-origin")
        self.record_birth(self.fixed_name,self.fixed_path,self.born_code)
        self.held.before(self.fixed_path)
        return self.born_code


def fixed_load(held,root,name,expected,registry):
    need(name in MODULE_NAMES and name not in sys.modules and name not in registry
         and valid_pin4(expected),"hosted-loader-name")
    path=root/"tools/ci"/(name+".py")
    body=held.body(path,expected_pin=expected)
    born=[]
    def record_birth(fixed_name,fixed_path,code):
        need(not born and fixed_name==name and fixed_path==path and type(code) is types.CodeType
             and code.co_filename==str(path),"hosted-loader-original-code")
        born.append((fixed_name,fixed_path,code))
    loader=FixedLoader(name,path,body,expected,held,record_birth)
    spec=importlib.util.spec_from_file_location(name,str(path),loader=loader,submodule_search_locations=None)
    need(type(spec) is importlib.machinery.ModuleSpec and spec.name==name and spec.origin==str(path)
         and spec.loader is loader and spec.submodule_search_locations is None,"hosted-loader-spec")
    module=importlib.util.module_from_spec(spec);direct=vars(module)
    need(type(module) is types.ModuleType and type(direct) is dict and module.__spec__ is spec
         and module.__loader__ is loader and module.__name__==name and module.__file__==str(path),
         "hosted-loader-module")
    sys.modules[name]=module
    loader.exec_module(module)
    need(len(born)==1 and born[0][:2]==(name,path) and born[0][2] is loader.born_code,
         "hosted-loader-code-retained")
    registry[name]=(module,spec,loader,path,direct,born[0][2]);module_rejoin(registry)
    return module


def module_rejoin(registry):
    for name,(m,sp,lo,path,direct,code) in registry.items():
        need(type(m) is types.ModuleType and type(sp) is importlib.machinery.ModuleSpec and
             type(lo) is FixedLoader and type(code) is types.CodeType and
             vars(m) is direct and type(direct) is dict and sys.modules.get(name) is m and
             direct.get("__name__")==name and direct.get("__spec__") is sp and
             direct.get("__loader__") is lo and direct.get("__file__")==str(path) and
             sp.name==name and sp.origin==str(path) and sp.loader is lo and
             lo.fixed_path==path and lo.fixed_name==name and lo.born_code is code and
             code.co_filename==str(path),"hosted-module-registry")
        _,_,_,prior=lo.held.before(path);need(prior==lo.fixed_pin,"hosted-module-original-source")


def control_ids(suite):
    if isinstance(suite,unittest.TestSuite):
        return [v for item in suite for v in control_ids(item)]
    return [suite.id()]


def run_controls(modules,registry):
    counts={}
    for name in CONTROL_NAMES:
        suite=unittest.TestLoader().loadTestsFromModule(modules[name])
        ids=sorted(control_ids(suite));expected=CONTROL_IDS[name]
        need(ids==expected and len(ids)==len(set(ids)),"hosted-control-exact-roster")
        result=unittest.TestResult();suite.run(result)
        need(result.testsRun==len(ids) and not (result.failures or result.errors or result.skipped or
             result.expectedFailures or result.unexpectedSuccesses),"hosted-control-result")
        module_rejoin(registry);counts[name]=result.testsRun
    need(archive_controls()==6 and boundary_controls()==9,"hosted-owner-inherited-controls")
    counts["archive-and-custody"]=15
    return counts


def audit(event,args):
    if event=="subprocess.Popen":
        need(AUDIT_MODE=="GIT" and GIT_LAUNCH is not None and type(args) is tuple
             and len(args)==4 and (args[0],args[1],args[2],args[3])==GIT_LAUNCH,
             "hosted-unapproved-subprocess")
    elif event.startswith(("socket.","urllib.Request")):
        need(AUDIT_MODE=="AUTHORITY","hosted-unapproved-network")
    elif event.startswith(("os.exec","os.spawn","os.posix_spawn")) or event in (
            "os.system","os.fork","os.forkpty","ctypes.dlopen","os.putenv","os.unsetenv",
            "os.remove","os.unlink","os.rename","os.rmdir","os.link","os.symlink",
            "os.chmod","os.chown","os.truncate","os.mount"):
        raise Refusal("hosted-unapproved-effect")
    elif event=="os.mkdir":
        need(AUDIT_MODE=="PUBLISH" and type(args) is tuple and len(args)==3 and
             WRITE_ROLE is not None and args[0]==WRITE_ROLE,"hosted-unapproved-mkdir")
    elif event=="open" and len(args)==3 and type(args[2]) is int:
        if args[2]&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND):
            need(AUDIT_MODE=="PUBLISH" and WRITE_ROLE is not None and args[0]==WRITE_ROLE,
                 "hosted-unapproved-write")
    elif event=="os.killpg":
        # Metadata child group-existence probe only. No signal delivery.
        need(AUDIT_MODE=="GIT" and type(args) is tuple and len(args)==2 and
             type(args[0]) is int and args[0]>0 and args[1]==0,
             "hosted-unapproved-group-signal")


def process_scope(mode):
    global AUDIT_MODE
    class Scope:
        def __enter__(self):
            global AUDIT_MODE
            need(AUDIT_MODE=="CLOSED" and mode in ("GIT","AUTHORITY","PUBLISH"),"hosted-scope-transition")
            AUDIT_MODE=mode
        def __exit__(self,typ,val,tb):
            global AUDIT_MODE
            need(AUDIT_MODE==mode,"hosted-scope-original")
            AUDIT_MODE="CLOSED"
    return Scope()


def exact_birth_directory(held,parent,name,existing):
    global WRITE_ROLE,MUTATED
    need(name in ("flitz-ram-fixed7-independent","ordinary","pilot","out") and WRITE_ROLE is None,
         "hosted-output-directory-name")
    held.ancestor(parent);held.dir_join_one(parent);fd=held.dirs[parent][0]
    if existing is not None:need(names_at(fd,len(existing))==existing,"hosted-output-parent-roster")
    try:os.stat(name,dir_fd=fd,follow_symlinks=False)
    except FileNotFoundError:pass
    else:raise Refusal("hosted-output-directory-exists")
    MUTATED=True;WRITE_ROLE=name
    try:os.mkdir(name,0o700,dir_fd=fd)
    finally:WRITE_ROLE=None
    path=parent/name
    _,m,_=held.directory(path,{(OWNER_UID,OWNER_GID)})
    need(stat.S_IMODE(m[2])==0o700 and names_at(held.dirs[path][0],0)==set(),
         "hosted-output-directory-birth")
    if existing is not None:need(names_at(fd,len(existing)+1)==existing|{name},"hosted-output-parent-birth-roster")
    return path


def publish(held,parent,name,raw,existing):
    global WRITE_ROLE,MUTATED
    need(name in ("authority.json","delta.lcov","roles.json","receipt.json") and type(raw) is bytes
         and len(raw)<=CAP and (bool(raw) or name=="delta.lcov") and WRITE_ROLE is None,
         "hosted-output-publish-role")
    held.ancestor(parent);held.dir_join_one(parent);pfd=held.dirs[parent][0]
    need(names_at(pfd,len(existing))==existing and name not in existing,"hosted-output-before-roster")
    MUTATED=True;WRITE_ROLE=name
    try:
        fd=os.open(name,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,
                   0o400,dir_fd=pfd)
    finally:WRITE_ROLE=None
    b=mark(os.fstat(fd))
    def birth(m):
        return stat.S_ISREG(m[2]) and stat.S_IMODE(m[2])==0o400 and m[3:5]==(OWNER_UID,OWNER_GID) and m[5]==1 and m[6]==0
    held.ancestor(parent);held.dir_join_one(parent)
    need(birth(b) and names_at(pfd,len(existing)+1)==existing|{name} and
         mark(os.stat(name,dir_fd=pfd,follow_symlinks=False))==b==mark(os.fstat(fd)),
         "hosted-output-before-first-byte")
    at=0
    while at<len(raw):
        n=os.write(fd,raw[at:at+65536]);need(0<n<=len(raw)-at,"hosted-output-short-write");at+=n
    os.fsync(fd);m=mark(os.fstat(fd))
    held.ancestor(parent);held.dir_join_one(parent)
    need(m[:6]==b[:6] and m[6]==len(raw) and names_at(pfd,len(existing)+1)==existing|{name}
         and mark(os.stat(name,dir_fd=pfd,follow_symlinks=False))==m==mark(os.fstat(fd)),
         "hosted-output-transition")
    need(bounded_read(fd,len(raw),CAP)==raw and m==mark(os.fstat(fd))==
         mark(os.stat(name,dir_fd=pfd,follow_symlinks=False)),"hosted-output-readback")
    os.close(fd);held.ancestor(parent);held.dir_join_one(parent)
    need(mark(os.stat(name,dir_fd=pfd,follow_symlinks=False))==m and
         names_at(pfd,len(existing)+1)==existing|{name},"hosted-output-postclose")
    os.fsync(pfd)
    return pin4(raw)


def exact_archive_intake(temp,authority,held):
    own={(OWNER_UID,OWNER_GID)}
    held.chain(temp,{(0,0),*own})
    work=temp/"flitz-ram-fixed7-independent"
    held.directory(work,own,full=True)
    held.roster(work,{"authority.json","ordinary","pilot","out"},4)
    for name in ("ordinary","pilot","out"):
        # out remains stable directory identity (owner will create outputs).
        held.directory(work/name,own,full=name!="out")
    need(names_at(held.dirs[work/"out"][0],0)==set(),"hosted-output-intake-absent")
    ord_rows=authority["ordinaryArtifacts"]+[authority["durableArtifact"]]
    held.roster(work/"ordinary",{r["name"] for r in ord_rows},44)
    candidates=[]
    for row in ord_rows:
        d=work/"ordinary"/row["name"]
        held.directory(d,own,full=True)
        names=names_at(held.dirs[d][0],1)
        need(len(names)==1,"hosted-archive-member-roster")
        held.roster(d,names,1)
        name=next(iter(names));need(name.endswith(".zip"),"hosted-archive-filename")
        candidates.append((row,d/name))
    d=work/"pilot";names=names_at(held.dirs[d][0],1)
    need(len(names)==1,"hosted-pilot-member-roster");held.roster(d,names,1)
    name=next(iter(names));need(name.endswith(".zip"),"hosted-pilot-archive-filename")
    candidates.append((authority["pilotArtifact"],d/name))
    need(len(candidates)==45 and len({p for _,p in candidates})==45,"hosted-archive-role-count")
    for row,p in candidates:
        held.admit(p,own,128*MIB,expected_size=row["bytes"])
    held.rejoin()
    need(len({held.files[p][1][:2] for _,p in candidates})==45,
         "hosted-archive-distinct-inodes")
    return work,candidates


def exact_archive_bodies(held,candidates):
    result={};expanded=0
    for row,path in candidates:
        held.rejoin()
        raw=held.body(path)
        archive_exact_raw(raw,row)
        expanded+=len(raw);need(expanded<=512*MIB and row["id"] not in result,"hosted-archive-total")
        result[row["id"]]=raw
    held.rejoin()
    return result


def event_environment(mode):
    global PHASE
    PHASE="EVENT"
    need(mode in ("authority","verify") and sys.argv==[sys.argv[0],"--"+mode] and
         sys.executable==str(STOCK_CP) and sys.flags.isolated==sys.flags.no_site==sys.flags.dont_write_bytecode==1,
         "hosted-invocation")
    # Remove the action credential from the environment before any child or
    # source/test import. It remains opaque in this authority frame only.
    tok=os.environ.pop("FLITZ_FIXED7_AUTHORITY_TOKEN",None)
    e=dict(os.environ)
    need((mode=="authority" and type(tok) is str) or (mode=="verify" and tok is None),
         "hosted-token-mode")
    need(not any(k.startswith(("ACTIONS_ID_TOKEN_REQUEST_","COVERAGE_")) or
                 k in ("GITHUB_TOKEN","GH_TOKEN","CODECOV_TOKEN","FLITZ_COVERAGE_API_TOKEN") for k in e),
         "hosted-no-provider-token")
    fixed={"GITHUB_REPOSITORY":REPO,"GITHUB_REPOSITORY_ID":str(REPO_ID),
           "GITHUB_REPOSITORY_OWNER_ID":"28989754","GITHUB_ACTOR":"strmt7",
           "GITHUB_TRIGGERING_ACTOR":"strmt7","GITHUB_EVENT_NAME":"push","GITHUB_REF":"refs/heads/main",
           "GITHUB_RUN_ATTEMPT":"1","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Linux","RUNNER_ARCH":"X64",
           "ImageOS":"ubuntu26","ImageVersion":PROFILE_IMAGE,"CI":"true","GITHUB_ACTIONS":"true",
           "GITHUB_JOB":"verify-fixed7-ordinary-absent-only","FLITZ_COVERAGE_BUILD_RESULT":"success",
           "GITHUB_API_URL":"https://api.github.com"}
    need(all(e.get(k)==v for k,v in fixed.items()),"hosted-current-event-environment")
    head=e.get("GITHUB_SHA")
    need(valid_git(head) and head!=NEXT_PARENT and e.get("GITHUB_WORKFLOW_SHA")==head and
         e.get("FLITZ_COVERAGE_HEAD")==head and re.fullmatch(r"[1-9][0-9]{0,15}",e.get("GITHUB_RUN_ID","")),
         "hosted-current-head")
    root=Path(e["GITHUB_WORKSPACE"]);temp=Path(e["RUNNER_TEMP"]);event=Path(e["GITHUB_EVENT_PATH"])
    need(root.is_absolute() and temp.is_absolute() and event.is_absolute() and root not in temp.parents
         and temp not in root.parents and Path.cwd()==root and event.parent==temp/"_github_workflow"
         and event.name=="event.json" and Path(__file__)==root/"tools/ci/flitz_ram_fixed7_hosted_owner.py",
         "hosted-fixed-runner-paths")
    return e,tok,head,root,temp,event


def event_document(raw,head):
    data=json_object(raw,canonical=False)
    need(type(data) is dict and data.get("before")==NEXT_PARENT and data.get("after")==head
         and data.get("ref")=="refs/heads/main" and data.get("forced") is False
         and data.get("created") is False and data.get("deleted") is False,"hosted-event-push")
    repo=data.get("repository");sender=data.get("sender")
    need(type(repo) is type(sender) is dict and repo.get("id")==REPO_ID and
         repo.get("full_name")==REPO and repo.get("private") is False and
         repo.get("owner",{}).get("id")==28989754 and sender.get("login")=="strmt7"
         and type(sender.get("id")) is int and sender["id"]==28989754,"hosted-event-owner")
    return data


def write_step_outputs(held,temp,path,authority,sha):
    global WRITE_ROLE,MUTATED
    need(path.parent==temp/"_runner_file_commands" and
         re.fullmatch(r"set_output_[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",path.name)
         is not None and valid_sha(sha),"hosted-output-step-file")
    own={(OWNER_UID,OWNER_GID)}
    held.directory(path.parent,own)
    held.ancestor(path);pfd=held.dirs[path.parent][0]
    b=mark(os.stat(path.name,dir_fd=pfd,follow_symlinks=False))
    need(stat.S_ISREG(b[2]) and b[3:5]==(OWNER_UID,OWNER_GID) and b[5]==1 and b[6]==0
         and not b[2]&0o7022,"hosted-output-step-file-original")
    ids=[r["id"] for r in authority["ordinaryArtifacts"]+[authority["durableArtifact"]]]
    identity=authority["identity"];pilot=authority["pilotArtifact"]
    need(len(ids)==44 and len(set(ids))==44 and all(type(i) is int and 0<i<2**53 for i in
         ids+[identity["fixed7Run"],pilot["id"]]),"hosted-output-step-ids")
    wire_out=("authority_sha256="+sha+"\nordinary_ids="+",".join(map(str,ids))+"\nfixed7_run="+
              str(identity["fixed7Run"])+"\nfixed7_id="+str(pilot["id"])+"\n").encode("ascii")
    need(len(wire_out)<=2048 and WRITE_ROLE is None,"hosted-output-step-extent")
    MUTATED=True;WRITE_ROLE=path.name
    try:fd=os.open(path.name,os.O_RDWR|os.O_APPEND|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=pfd)
    finally:WRITE_ROLE=None
    held.ancestor(path)
    need(mark(os.fstat(fd))==b==mark(os.stat(path.name,dir_fd=pfd,follow_symlinks=False)),
         "hosted-output-step-prebyte")
    at=0
    while at<len(wire_out):
        n=os.write(fd,wire_out[at:]);need(0<n<=len(wire_out)-at,"hosted-output-step-short");at+=n
    os.fsync(fd);m=mark(os.fstat(fd))
    need(m[:6]==b[:6] and m[6]==len(wire_out) and bounded_read(fd,len(wire_out),2048)==wire_out
         and m==mark(os.fstat(fd))==mark(os.stat(path.name,dir_fd=pfd,follow_symlinks=False)),
         "hosted-output-step-readback")
    os.close(fd);held.ancestor(path)
    need(mark(os.stat(path.name,dir_fd=pfd,follow_symlinks=False))==m,"hosted-output-step-postclose")


def validate_authority(value, ctx, tree):
    exact_keys(value,"schema identity nativeTree buildRows summaryJob ordinaryArtifacts durableArtifact pilotArtifact pilotMarkers durableMarker rawLogsPersisted providerUploaded artifactBodiesRead",
               "hosted-authority-fields")
    need(value["schema"]=="flitzram-hosted-fixed7-ordinary-authority-v1"
         and value["rawLogsPersisted"] is value["providerUploaded"] is value["artifactBodiesRead"] is False,
         "hosted-authority-scope")
    event=value["identity"]
    exact_keys(event,"repo repoId head tree parent event ref ordinaryRun fixed7Run attempt fixed7Job image",
               "hosted-authority-event-fields")
    need(event["repo"]==REPO and type(event["repoId"]) is int and event["repoId"]==REPO_ID
         and event["parent"]==NEXT_PARENT and valid_git(tree) and event["tree"]==tree and
         valid_git(ctx["head"]) and event["head"]==ctx["head"] and event["head"]!=NEXT_PARENT
         and event["event"]=="push" and event["ref"]=="refs/heads/main" and
         type(event["ordinaryRun"]) is int and event["ordinaryRun"]==ctx["run"] and
         type(event["fixed7Run"]) is int and 0<event["fixed7Run"]<2**53 and
         type(event["fixed7Job"]) is int and 0<event["fixed7Job"]<2**53 and
         event["image"] in ("20261214.36.1",PROFILE_IMAGE) and
         type(ctx["attempt"]) is type(event["attempt"]) is int and ctx["attempt"]==event["attempt"]==1,
         "hosted-authority-event")
    ordinary=value["ordinaryArtifacts"];durable=value["durableArtifact"];pilot=value["pilotArtifact"]
    need(type(ordinary) is list and len(ordinary)==43 and type(durable) is type(pilot) is dict,
         "hosted-authority-archive-count")
    refs=[];ids=set();hashes=set();names=set();total=0
    for row in ordinary+[durable,pilot]:
        extra=" lane" if row is not pilot else ""
        exact_keys(row,"name id bytes sha256"+extra,"hosted-authority-archive-fields")
        cap=CAP if row is pilot else 64*MIB if row is durable else 128*MIB
        need(type(row["name"]) is str and ARTIFACT_NAME.fullmatch(row["name"]) is not None
             and row["name"] not in names and type(row["id"]) is int and 0<row["id"]<2**53
             and row["id"] not in ids and type(row["bytes"]) is int and 0<row["bytes"]<=cap
             and valid_sha(row["sha256"]) and row["sha256"] not in hashes,"hosted-authority-archive-role")
        names.add(row["name"]);ids.add(row["id"]);hashes.add(row["sha256"]);total+=row["bytes"]
        need(total<=512*MIB,"hosted-authority-archive-total")
        refs.append(row)
    need(all(type(r["lane"]) is str and ARTIFACT_LANE.fullmatch(r["lane"]) is not None and
             r["name"]==f"flitz-coverage-{r['lane']}-{event['ordinaryRun']}-1" for r in ordinary)
         and len({r["lane"] for r in ordinary})==43 and
         durable["lane"]=="DURABLE" and durable["name"]==f"flitz-ram-ordinary-line-union-{event['ordinaryRun']}-1"
         and pilot["name"]==f"flitz-ram-fixed7-zero-{event['fixed7Run']}-1"
         and type(event["fixed7Run"]) is int and event["fixed7Run"]!=event["ordinaryRun"],"hosted-authority-distinct-runs")
    return refs


def exact_source_inventory(native, universe, inv, maintained, event, installed_role_map):
    # This is local current checkout geometry reconstructed independently by
    # ordinary.context from HEAD/index/source bytes, not artifact data.
    need(type(native) is dict and type(universe) is dict and type(inv) is dict and type(maintained) is dict
         and universe["head"]==event["head"] and universe["tree"]==event["tree"]
         and universe["all_tracked_head_index_exact"] is True and type(universe["rows"]) is list,
         "hosted-local-current-source")
    rows={}
    for row in universe["rows"]:
        exact_keys(row,"path mode git language class","hosted-local-universe-row")
        path=row["path"]
        need(type(path) is str and path in native and path not in rows and row["mode"]=="100644"
             and row["git"]==native[path][0],"hosted-local-official-native-join")
        rows[path]=row
        if row["class"]=="suffix-exempt":
            need(path not in inv and row["language"] is None,"hosted-local-suffix-exempt")
        else:
            need(path in inv and inv[path]["path"]==path and inv[path]["git"]==row["git"]
                 and inv[path]["class"]==row["class"] and inv[path]["language"]==row["language"]
                 and type(inv[path]["native_bytes"]) is int and inv[path]["native_bytes"]==native[path][1],
                 "hosted-local-source-inventory-join")
    need(set(rows)==set(native) and list(rows)==sorted(rows)
         and set(inv)=={p for p,r in rows.items() if r["class"]!="suffix-exempt"}
         and universe["tracked"]==len(rows) and universe["classified"]==len(inv)
         and universe["suffix_exempt"]==len(rows)-len(inv),"hosted-local-source-complete")
    need(type(installed_role_map) is dict and type(installed_role_map.get("roles")) is list
         and installed_role_map["repo"]=="FlitzRAM" and not installed_role_map["metadata_only"],
         "hosted-local-python-role-map")
    py={r["path"]:r["class"] for r in installed_role_map["roles"]}
    need(len(py)==len(installed_role_map["roles"])==167 and sum(v=="maintained" for v in py.values())==98
         and sum(v=="test" for v in py.values())==69
         and all(p in native and p in inv and inv[p]["language"]=="python" and inv[p]["class"]==kind
                 for p,kind in py.items()),"hosted-local-python-complete")
    need({p for p,r in inv.items() if r["language"]=="python" and r["class"] in ("maintained","test")}==set(py),
         "hosted-local-python-no-omission")
    need(set(maintained)=={p for p,r in inv.items() if r["language"]=="native" and r["class"]=="maintained"}
         and len(maintained)==229 and all(inv[p]==r for p,r in maintained.items())
         and len([p for p in maintained if p.endswith(".hlsl")])==4,"hosted-local-native-229")
    return rows


def extract_pilot_source(v, workflow_raw):
    content=workflow_raw.decode("utf-8","strict")
    def literal(name):
        marks=re.findall(r"^ +"+name+r": '([A-Za-z0-9+/=]+)'$",content,re.MULTILINE)
        need(len(marks)==1,"hosted-pilot-source-literals")
        return marks[0]
    actor=v.inflate_selected(literal("FLITZ_FIXED7_ACTOR_Z1")+literal("FLITZ_FIXED7_ACTOR_Z2"),v.ACTOR_PIN,24000)
    plan=v.inflate_selected(literal("FLITZ_FIXED7_PLAN_Z"),v.PLAN_PIN,24000)
    return actor,plan


def archive_exact_raw(raw, row):
    need(type(raw) is bytes and type(row) is dict and len(raw)==row["bytes"]
         and digest(raw)==row["sha256"],"hosted-archive-raw-authority")
    return raw


def final_absent_geometry(rows,summary,report,maintained,shader_roles):
    # Independent row-derived terminal geometry; never accept a scalar
    # supplement claim merely because the zero-only report bytes match.
    need(type(rows) is list and type(maintained) is dict and len(rows)==len(maintained)==229
         and all(type(p) is str and type(v) is dict and {"git","lines"}<=set(v)
                 for p,v in maintained.items()) and type(report) is bytes,
         "hosted-final-all229")
    row_keys=set("path nativeGit1 state languageRole ordinaryCompiled ordinaryMapped ordinaryDA "
                 "fixed7ActualMappedLines supplementLines".split())
    need(all(type(r) is dict and set(r)==row_keys and type(r["path"]) is str for r in rows)
         and [r["path"] for r in rows]==sorted(maintained),"hosted-final-row-roster")
    shaders=set(shader_roles)
    need(len(shaders)==4 and shaders<=set(maintained),"hosted-final-shader-roster")
    out=[];supplement_files=0;supplement_lines=0
    ordinary_files=0;ordinary_lines=0;fixed_files=0;fixed_lines=0
    for r in rows:
        path=r["path"];inv=maintained[path];n=inv["lines"]
        ordinary=r["ordinaryDA"];mapped=r["fixed7ActualMappedLines"];extra=r["supplementLines"]
        need(type(n) is int and n>0 and r["nativeGit1"]==inv["git"]
             and type(ordinary) is type(extra) is int and 0<=ordinary<=n and 0<=extra<=n
             and type(r["ordinaryCompiled"]) is type(r["ordinaryMapped"]) is bool
             and (not r["ordinaryMapped"] or r["ordinaryCompiled"])
             and (not ordinary or r["ordinaryMapped"])
             and type(mapped) is list and all(type(x) is int and 1<=x<=n for x in mapped)
             and mapped==sorted(set(mapped)),"hosted-final-row-geometry")
        ordinary_files+=int(ordinary>0);ordinary_lines+=ordinary
        fixed_files+=int(bool(mapped));fixed_lines+=len(mapped)
        expected_extra=len(mapped) if not ordinary and path not in shaders else 0
        need(extra==expected_extra,"hosted-final-exact-absent")
        if extra:
            need(r["state"]=="FIXED7_CLANG22_ACTUAL_ZERO_ABSENT_ORDINARY_DA",
                 "hosted-final-absent-only")
            supplement_files+=1;supplement_lines+=extra
            out.append("SF:"+path);out.extend("DA:"+str(x)+",0" for x in mapped)
            out.extend(("LF:"+str(extra),"LH:0","end_of_record"))
        if path in shaders:
            need(extra==ordinary==0 and not mapped
                 and r["languageRole"]=="maintained-hlsl-shader"
                 and r["state"]=="MAINTAINED_HLSL_SHADER_UNASSESSED_BY_CPU_ROUTES",
                 "hosted-final-shader")
        else:
            need(r["languageRole"]=="maintained-cpp-source-or-header","hosted-final-cpp-role")
            if ordinary:need(r["state"]=="ORDINARY_DA_PRESERVED","hosted-final-ordinary-preserved")
    expected=("\n".join(out)+("\n" if out else "")).encode("ascii")
    exact_keys(summary,"ordinaryFiles ordinaryLines ordinaryPositiveLines fixed7MappedFiles fixed7MappedLines "
               "supplementFiles supplementLines supplementObservedHits separateCompilerGeometry branchesUploaded "
               "functionsUploaded emptyDeltaSkipUpload maintainedRosterCount cppMaintainedRoles hlslMaintainedRoles "
               "shaderExecutableMappingAssessed shaderSupplementLines","hosted-final-summary-keys")
    numbers={"ordinaryFiles":ordinary_files,"ordinaryLines":ordinary_lines,
             "fixed7MappedFiles":fixed_files,"fixed7MappedLines":fixed_lines,
             "supplementFiles":supplement_files,"supplementLines":supplement_lines,"supplementObservedHits":0,
             "maintainedRosterCount":229,"cppMaintainedRoles":225,"hlslMaintainedRoles":4,
             "shaderSupplementLines":0}
    flags={"separateCompilerGeometry":True,"branchesUploaded":False,"functionsUploaded":False,
           "emptyDeltaSkipUpload":not bool(expected),"shaderExecutableMappingAssessed":False}
    need(report==expected and all(type(summary[k]) is int and summary[k]==v for k,v in numbers.items())
         and all(summary[k] is v for k,v in flags.items())
         and type(summary["ordinaryPositiveLines"]) is int and 0<=summary["ordinaryPositiveLines"]<=ordinary_lines,
         "hosted-final-report-summary")
    return expected


def compose_live(authority, context, archive_bytes, source_data, v, ordinary, produce):
    ctx, config_hash, enabled, disabled, inv, maintained, group_lanes, universe=context[:8]
    event=authority["identity"];tree=universe["tree"]
    refs=validate_authority(authority,ctx,tree)
    native=authority["nativeTree"]
    need(type(source_data) is dict and type(archive_bytes) is dict
         and set(archive_bytes)=={r["id"] for r in refs}, "hosted-archive-data-roster")
    role_map=json_object(source_data[PYTHON_ROLE_PATH])
    exact_source_inventory(native,universe,inv,maintained,event,role_map)
    need(type(enabled) is list and enabled==list(v.ORDINARY_ENABLED)
         and type(disabled) is list and disabled==list(v.ORDINARY_DISABLED)
         and group_lanes==set(v.ORDINARY_GROUPS) and config_hash==v.ORDINARY_CONFIG_PIN[1],
         "hosted-live-lanes")
    for path in source_data:
        raw=source_data[path]
        need(type(raw) is bytes and path in native and native[path]==[pin4(raw)[2],len(raw)],
             "hosted-held-source-native-join")
    ordinary_wf=source_data[v.NATIVE_PATH];pilot_wf=source_data[v.PILOT_PATH]
    binding=v.live_source_binding(event,native,ordinary_wf,pilot_wf)
    actor,plan_raw=extract_pilot_source(v,pilot_wf)
    plan=v.sealed(plan_raw,v.PLAN_PIN)
    expected_source=set(plan["scopePaths"])|set(v.ORDINARY_HELPER_PINS)|{
        v.ORDINARY_CONFIG_PATH,v.NATIVE_PATH,v.PILOT_PATH,PYTHON_ROLE_PATH}
    need(set(source_data)==expected_source,"hosted-held-source-roster")
    ordinal_rows=authority["ordinaryArtifacts"]
    need([row["lane"] for row in ordinal_rows]==enabled,"hosted-authority-lane-order")
    index_raw=ordinary.wire(ordinary.manifest(ctx,config_hash,enabled,disabled,[
        {"lane":r["lane"],"id":r["id"],"bytes":r["bytes"],"sha256":r["sha256"]}
        for r in ordinal_rows]))
    index_sha=digest(index_raw)
    base={k:event[k] for k in ("repoId","head","tree","parent","event","ref","attempt")}
    need(type(authority["buildRows"]) is list and len(authority["buildRows"])==43,"hosted-authority-build-rows")
    ordinary_meta={**base,"run":event["ordinaryRun"],"workflowPath":v.NATIVE_PATH,
                   "workflowPin4":binding["ordinaryWorkflowPin4"],"jobConclusion":"success",
                   "summaryConclusion":"success","indexSHA256":index_sha,"buildRows":authority["buildRows"]}
    drow=authority["durableArtifact"];prow=authority["pilotArtifact"]
    dmark=authority["durableMarker"];pmark=authority["pilotMarkers"]
    exact_keys(dmark,"terminalMarker receiptSHA256","hosted-durable-marker-fields")
    exact_keys(pmark,"image stockMarkers objectMarkers terminalMarker carrierMarker receiptSHA256",
               "hosted-pilot-marker-fields")
    need(valid_sha(dmark["receiptSHA256"]) and valid_sha(pmark["receiptSHA256"])
         and pmark["image"]==event["image"],"hosted-marker-receipt-authority")
    def arc(row):
        return archive_exact_raw(archive_bytes[row["id"]],row)
    durable_raw=arc(drow)
    durable_members=strict_archive(durable_raw,DURABLE_CAPS,64*MIB,64*MIB)
    need(v.unpack_durable(durable_raw)==durable_members and durable_members["ordinary-index.json"]==index_raw
         and digest(durable_members["ordinary-line-union.receipt.json"])==dmark["receiptSHA256"],
         "hosted-durable-marker-index")
    fixed_raw=arc(prow)
    fixed_members=strict_archive(fixed_raw,FIXED7_CAPS,CAP,CAP)
    receipt_pin=pin4(fixed_members["baseline-receipt.json"])
    need(receipt_pin[1]==pmark["receiptSHA256"],"hosted-fixed7-log-receipt-sha")
    pilot_meta={**base,"run":event["fixed7Run"],"job":event["fixed7Job"],"workflowPath":v.PILOT_PATH,
                "workflowPin4":binding["pilotWorkflowPin4"],"actorPin4":v.ACTOR_PIN,"planPin4":v.PLAN_PIN,
                "image":pmark["image"],"jobConclusion":"success","producerConclusion":"success",
                "uploadConclusion":"success","artifactId":prow["id"],"artifactName":prow["name"],
                "archiveBytes":prow["bytes"],"archiveSHA256":prow["sha256"],"expired":False,
                "receiptPin4":receipt_pin,"terminalMarker":pmark["terminalMarker"],
                "carrierMarker":pmark["carrierMarker"],"stockMarkers":pmark["stockMarkers"],
                "objectMarkers":pmark["objectMarkers"]}
    durable_meta={**base,"run":event["ordinaryRun"],"workflowPath":v.NATIVE_PATH,
                  "workflowPin4":binding["ordinaryWorkflowPin4"],"summaryJob":authority["summaryJob"],
                  "summaryConclusion":"success","renderConclusion":"success","retainConclusion":"success",
                  "artifactId":drow["id"],"artifactName":drow["name"],"archiveBytes":drow["bytes"],
                  "archiveSHA256":drow["sha256"],"expired":False,"receiptSHA256":dmark["receiptSHA256"],
                  "terminalMarker":dmark["terminalMarker"],"indexSHA256":index_sha}
    ordinary_raw=[];expanded=0
    for row in ordinal_rows:
        raw=arc(row)
        members=strict_archive(raw,ORDINARY_CAPS,128*MIB,112*MIB)
        expanded+=sum(map(len,members.values()))
        need(expanded<=512*MIB and ordinary.unpack(raw)==members,"hosted-ordinary-strict-raw-join")
        ordinary_raw.append(raw)
    need(len(ordinary_raw)==43,"hosted-ordinary-all43")
    # These are independently reconstructed local source and event, not
    # durable archive-controlled universe or receipt values.
    push={"ref":"refs/heads/main","before":NEXT_PARENT,"after":event["head"],"forced":False,
          "created":False,"deleted":False,"repository":{"id":REPO_ID,"full_name":REPO,"private":False}}
    result=v.verify_same_push(event,ctx,config_hash,enabled,disabled,inv,maintained,group_lanes,universe,
            index_raw,index_sha,ordinary_raw,plan_raw,native,{p:source_data[p] for p in plan["scopePaths"]},
            pilot_meta,fixed_raw,binding["pilotWorkflowPin4"],actor,pilot_wf,ordinary_wf,
            {p:source_data[p] for p in v.ORDINARY_HELPER_PINS},ordinary_meta,
            source_data[v.ORDINARY_CONFIG_PATH],binding,
            durable_join={"metadata":durable_meta,"archive":durable_raw,"universe":universe,"push":push})
    need(result["durableOrdinaryIndependentRejoin"] is True and result["normalizedReceiptRejoined"] is True
         and result["durableOrdinaryPin4"]=={k:pin4(b) for k,b in durable_members.items()}
         and result["rawLLVMExportIndependentlyReparsed"] is result["runtimeExecution"] is
         result["providerUploaded"] is False,"hosted-independent-full-composition")
    final_absent_geometry(result["rows"],result["summary"],result["report"],maintained,v.SHADER_ROLES)
    return result,expanded


def capacity_sample(temp):
    fd=os.open("/proc/meminfo",FILE_OPEN);chunks=[];size=0
    try:
        while True:
            data=os.read(fd,min(65536,65537-size))
            if not data:break
            chunks.append(data);size+=len(data);need(size<=65536,"capacity-meminfo-bound")
    finally:os.close(fd)
    rows=re.findall(rb"^MemAvailable:[ \t]+([1-9][0-9]{0,12}) kB$",b"".join(chunks),re.MULTILINE)
    need(len(rows)==1,"capacity-memory-observation")
    fs=os.statvfs(temp)
    return int(rows[0]),fs.f_bavail*fs.f_frsize,os.getloadavg()[0]


def capacity_check(row):
    need(type(row) is tuple and len(row)==3,"capacity-observation")
    mem,disk,load=row
    need(type(mem) is int and mem>=6*1024*1024,"capacity-memory")
    need(type(disk) is int and disk>=2*1024**3,"capacity-disk")
    need(type(load) is float and 0<=load<float("inf"),"capacity-load-shape")
    return load<=2.0


def capacity_wait(sample,clock,pause):
    start=clock();need(type(start) is float and 0<=start<float("inf"),"capacity-clock")
    deadline=start+30.0;previous=start
    for attempt in range(7):
        good=capacity_check(sample())
        now=clock();need(type(now) is float and previous<=now<=deadline,"capacity-deadline")
        if good:return attempt
        need(attempt<6 and deadline-now>=5.0,"capacity-load")
        pause(5);previous=clock()
        need(type(previous) is float and now+5.0<=previous<=deadline,"capacity-wait")
    raise Refusal("capacity-load")


def profile_limits():
    for role,limit in ((resource.RLIMIT_AS,3*1024**3),(resource.RLIMIT_CPU,180),
                       (resource.RLIMIT_NOFILE,256),(resource.RLIMIT_FSIZE,16*MIB)):
        soft,hard=resource.getrlimit(role)
        need(type(soft) is type(hard) is int and 0<soft<=hard<=limit,"hosted-resource-limit")
    need(resource.getrlimit(resource.RLIMIT_CORE)==(0,0),"hosted-core-limit")


def source_bootstrap(root,event_path,head,source,environment):
    own={(OWNER_UID,OWNER_GID)}
    source.chain(root,{(0,0),*own})
    source.directory(root/"tools",own,full=True)
    source.directory(root/"tools/ci",own,full=True)
    source.chain(event_path.parent,{(0,0),*own})
    source.admit(event_path,own,CAP);event_raw=source.body(event_path)
    event_document(event_raw,head)
    owner_path=root/"tools/ci/flitz_ram_fixed7_hosted_owner.py"
    pin_text=environment.get("FLITZ_FIXED7_OWNER_PIN4","")
    need(type(pin_text) is str and 0<len(pin_text)<=256,"hosted-outer-owner-pin-text")
    owner_pin=json.loads(pin_text)
    need(valid_pin4(owner_pin) and owner_pin[0]>0,"hosted-outer-owner-pin")
    source.admit(owner_path,own,CAP,expected_size=owner_pin[0])
    source.body(owner_path,expected_pin=owner_pin)
    for name,pin in MODULE_PINS.items():
        path=root/"tools/ci"/(name+".py")
        source.admit(path,own,CAP,expected_size=pin[0])
    for name,pin in MODULE_PINS.items():
        source.body(root/"tools/ci"/(name+".py"),expected_pin=pin)
    registry={};modules={}
    for name in CORE_NAMES:
        modules[name]=fixed_load(source,root,name,MODULE_PINS[name],registry)
    module_rejoin(registry)
    return event_raw,owner_pin,modules,registry


def selected_source_data(source,root,context,v):
    # Source context supplies actual physical source and native canonical
    # identities. No source body may be substituted by an artifact.
    inv=context[4];own={(OWNER_UID,OWNER_GID)}
    def read_role(path,want=None):
        p=root/path
        need(path in inv and inv[path]["native_bytes"] is not None,"hosted-selected-source-role")
        if p not in source.files:
            source.chain(p.parent,{(0,0),*own});source.admit(p,own,CAP,expected_size=inv[path]["bytes"])
        raw=source.body(p)
        need(len(raw)==inv[path]["bytes"] and digest(raw)==inv[path]["sha256"],"hosted-source-current-physical")
        body=raw if inv[path]["normalization"]=="raw" else raw.replace(b"\r\n",b"\n")
        need((inv[path]["normalization"]=="raw" or
              (inv[path]["normalization"]=="explicit-crlf" and body.replace(b"\n",b"\r\n")==raw)) and
             len(body)==inv[path]["native_bytes"] and digest(body)==inv[path]["native_sha256"] and
             pin4(body)[2]==inv[path]["git"] and (want is None or pin4(body)==want),
             "hosted-source-current-canonical")
        return body
    pilot=read_role(v.PILOT_PATH);ordinary=read_role(v.NATIVE_PATH)
    actor,plan_raw=extract_pilot_source(v,pilot);plan=v.sealed(plan_raw,v.PLAN_PIN)
    data={v.PILOT_PATH:pilot,v.NATIVE_PATH:ordinary}
    for path in sorted(set(plan["scopePaths"])|set(v.ORDINARY_HELPER_PINS)|{
                       v.ORDINARY_CONFIG_PATH,PYTHON_ROLE_PATH}):
        need(path not in data,"hosted-selected-source-distinct")
        data[path]=read_role(path,v.ORDINARY_HELPER_PINS.get(path))
    variants=[r["id"] for r in plan["variants"]]
    need(len(variants)==7 and len(set(variants))==7,"hosted-pilot-plan-variants")
    source.rejoin(bodies=True)
    return data,variants


def check_module_current(context,source,root,owner_pin):
    inv=context[4]
    for name,pin in {**MODULE_PINS,"flitz_ram_fixed7_hosted_owner":owner_pin}.items():
        path="tools/ci/"+name+".py"
        r=inv.get(path);p=root/path
        need(type(r) is dict and r["git"]==pin[2] and r["bytes"]==r["native_bytes"]==pin[0]
             and r["sha256"]==r["native_sha256"]==pin[1] and r["normalization"]=="raw"
             and r["class"]==("test" if name.startswith("test_") else "maintained") and
             r["language"]=="python" and pin==source.files[p][3],"hosted-module-current-source")


def actual_main(mode):
    global PHASE
    e,token,head,root,temp,event_path=event_environment(mode)
    profile_limits()
    PHASE="CAPACITY_PRE"
    waits=capacity_wait(lambda:capacity_sample(temp),time.monotonic,time.sleep)
    need(type(waits) is int and 0<=waits<=6,"hosted-capacity-waits")
    sys.addaudithook(audit)
    stock_held=None;source=None;work_held=None;reader=None;registry={};authority_module=None;stock=None
    finished=False
    def retire():
        nonlocal stock_held,source,work_held
        if reader is not None:
            need(not reader.active,"hosted-no-open-git")
        module_rejoin(registry)
        if stock is not None and stock.context is not None:stock.rejoin()
        for h in (work_held,source,stock_held):
            if h is not None:h.retire()
        stock_held=source=work_held=None
    try:
        PHASE="STOCK_LIVE"
        stock_held=HeldPaths();stock=HostedStock(stock_held)
        context_tls=stock.start()
        source=HeldPaths()
        PHASE="SOURCE_BOOTSTRAP"
        event_raw,owner_pin,modules,registry=source_bootstrap(root,event_path,head,source,e)
        authority_module=modules["flitz_ram_fixed7_hosted_authority"]
        produce=modules["flitz_coverage_produce"];ordinary=modules["flitz_coverage_summary"]
        v=modules["flitz_ram_fixed7_delta"]
        PHASE="SOURCE_CURRENT"
        reader=GitReader(root,source,stock,e,head,NEXT_PARENT)
        with process_scope("GIT"):
            reader.parent_version()
            ordinary_context=with_ordinary_source(produce,ordinary,reader,e)
        ctx,ch,enabled,disabled,inv,maintained,groups,universe,again,source_root,source_mark=ordinary_context
        need(ctx["repo"]==REPO and ctx["head"]==head and ctx["build"]=="success" and ctx["attempt"]==1
             and ctx["repo_id"]==REPO_ID and valid_git(universe["tree"]) and source_root==root and again==event_raw,
             "hosted-context-exact")
        check_module_current(ordinary_context,source,root,owner_pin)
        source_data,variants=selected_source_data(source,root,ordinary_context,v)
        need(enabled==list(v.ORDINARY_ENABLED) and disabled==list(v.ORDINARY_DISABLED) and
             groups==set(v.ORDINARY_GROUPS) and ch==v.ORDINARY_CONFIG_PIN[1],"hosted-config-current")
        stock_scalar=stock.receipt()
        PHASE="ARCHIVE_AUTHORITY"
        if mode=="authority":
            # Only the independent read-only authority actor ever receives
            # this action token. All child envs already exclude it.
            need(valid_git(universe["tree"]) and token is not None,"hosted-authority-token")
            stock.rejoin()
            with process_scope("AUTHORITY"):
                authority=authority_module.collect(token,head,universe["tree"],ctx["run"],enabled,variants,
                    [(lane,ordinary.artifact_name(ctx,lane)) for lane in enabled],context=context_tls)
            token=None
            validate_authority(authority,ctx,universe["tree"])
            exact_source_inventory(authority["nativeTree"],universe,inv,maintained,authority["identity"],
                                   json_object(source_data[PYTHON_ROLE_PATH]))
            binding=v.live_source_binding(authority["identity"],authority["nativeTree"],
                                          source_data[v.NATIVE_PATH],source_data[v.PILOT_PATH])
            with process_scope("GIT"):
                with_ordinary_source(produce,ordinary,reader,e,ordinary_context)
            stock.rejoin();reader.rejoin();source.rejoin(bodies=True);module_rejoin(registry)
            # This field is a held rejoin, not a premature descriptor-close claim.
            # The dependent step can run only after this step's natural zero and retire().
            PHASE="AUTHORITY_OUTPUT"
            raw=wire({"schema":"flitzram-hosted-fixed7-authority-receipt-v1","authority":authority,
                      "sourceBinding":binding,"stock":stock_scalar,"eventPin4":pin4(event_raw),
                      "ownerPin4":owner_pin,"sourceRejoinedBeforePublish":True,"providerUploaded":False})
            work_held=HeldPaths()
            work_held.chain(temp,{(0,0),(OWNER_UID,OWNER_GID)})
            with process_scope("PUBLISH"):
                work=exact_birth_directory(work_held,temp,"flitz-ram-fixed7-independent",None)
                for name,existing in (("ordinary",set()),("pilot",{"ordinary"}),("out",{"ordinary","pilot"})):
                    exact_birth_directory(work_held,work,name,existing)
                proof=publish(work_held,work,"authority.json",raw,{"ordinary","pilot","out"})
                write_step_outputs(work_held,temp,Path(e["GITHUB_OUTPUT"]),authority,proof[1])
            retire();finished=True
            print("FLITZ_RAM_FIXED7_HOSTED_AUTHORITY PASS ordinary=43 durable=1 pilot=1 receipt="+proof[1]+
                  " provider=NO bodies=NO waits="+str(waits),flush=True)
            return 0
        # The verify step has no token, no OIDC and no network capability in
        # the Python audit scope; the pinned download action ran separately.
        work_held=HeldPaths();work_held.chain(temp,{(0,0),(OWNER_UID,OWNER_GID)})
        work=temp/"flitz-ram-fixed7-independent"
        own={(OWNER_UID,OWNER_GID)}
        work_held.directory(work,own,full=True)
        work_held.roster(work,{"authority.json","ordinary","pilot","out"},4)
        ap=work/"authority.json";work_held.admit(ap,own,CAP)
        raw=work_held.body(ap);sha=e.get("FLITZ_FIXED7_AUTHORITY_SHA256")
        need(valid_sha(sha) and digest(raw)==sha,"hosted-authority-output-pin")
        proof=json_object(raw)
        exact_keys(proof,"schema authority sourceBinding stock eventPin4 ownerPin4 sourceRejoinedBeforePublish providerUploaded",
                   "hosted-authority-package")
        need(proof["schema"]=="flitzram-hosted-fixed7-authority-receipt-v1" and proof["stock"]==stock_scalar
             and proof["eventPin4"]==pin4(event_raw) and proof["ownerPin4"]==owner_pin
             and proof["sourceRejoinedBeforePublish"] is True and proof["providerUploaded"] is False,
             "hosted-authority-same-event-stock")
        authority=proof["authority"];refs=validate_authority(authority,ctx,universe["tree"])
        exact_source_inventory(authority["nativeTree"],universe,inv,maintained,authority["identity"],
                               json_object(source_data[PYTHON_ROLE_PATH]))
        binding=v.live_source_binding(authority["identity"],authority["nativeTree"],
                                      source_data[v.NATIVE_PATH],source_data[v.PILOT_PATH])
        need(binding==proof["sourceBinding"],"hosted-same-event-binding")
        PHASE="PURE_CONTROLS"
        owner_module=sys.modules.get("__main__")
        need(type(owner_module) is types.ModuleType and "flitz_ram_fixed7_hosted_owner" not in sys.modules and
             owner_module.__file__==str(root/"tools/ci/flitz_ram_fixed7_hosted_owner.py"),
             "hosted-owner-alias-original")
        sys.modules["flitz_ram_fixed7_hosted_owner"]=owner_module
        for name in CONTROL_NAMES:modules[name]=fixed_load(source,root,name,MODULE_PINS[name],registry)
        counts=run_controls(modules,registry)
        need(sys.modules.get("flitz_ram_fixed7_hosted_owner") is owner_module,"hosted-owner-alias-rejoin")
        PHASE="ARCHIVE_METADATA"
        work,candidates=exact_archive_intake(temp,authority,work_held)
        need({r["id"] for r in refs}=={r["id"] for r,_ in candidates},"hosted-exact-45-intake")
        PHASE="ARCHIVE_BODIES"
        need(capacity_check(capacity_sample(temp)),"capacity-load")
        archives=exact_archive_bodies(work_held,candidates)
        PHASE="PRIVATE_COMPOSITION"
        result,expanded=compose_live(authority,ordinary_context,archives,source_data,v,ordinary,produce)
        PHASE="SOURCE_FINAL"
        with process_scope("GIT"):
            with_ordinary_source(produce,ordinary,reader,e,ordinary_context)
        need(stock.receipt()==stock_scalar,"hosted-stock-final")
        source.rejoin(bodies=True);work_held.rejoin(bodies=True);module_rejoin(registry)
        PHASE="DELTA_OUTPUT"
        report=result["report"];roles=wire(result["rows"])
        summary=result["summary"]
        receipt=wire({"schema":"flitzram-fixed7-independent-absent-only-receipt-v1",
                      "authorityPin4":pin4(raw),"identity":authority["identity"],"sourceBinding":binding,
                      "stock":stock_scalar,"controlCounts":counts,"summary":summary,
                      "durableOrdinaryPin4":result["durableOrdinaryPin4"],"deltaPin4":pin4(report),
                      "rolesPin4":pin4(roles),"ordinaryArchiveExpandedBytes":expanded,
                      "rawLLVMExportIndependentlyReparsed":False,"runtimeExecution":False,
                      "providerEligible":False,"providerUploaded":False,"wholeExecutableDenominatorComplete":False})
        need(capacity_check(capacity_sample(temp)),"capacity-load")
        with process_scope("PUBLISH"):
            out=work/"out";p1=publish(work_held,out,"delta.lcov",report,set())
            p2=publish(work_held,out,"roles.json",roles,{"delta.lcov"})
            p3=publish(work_held,out,"receipt.json",receipt,{"delta.lcov","roles.json"})
        need(p1==pin4(report) and p2==pin4(roles) and p3==pin4(receipt),"hosted-output-final-pins")
        work_held.rejoin();retire();finished=True
        print("FLITZ_RAM_FIXED7_HOSTED_ABSENT_ONLY PASS ordinary=43 fixed7=7 maintained=229 controls="+
              str(sum(counts.values()))+" deltaLines="+str(summary["supplementLines"])+
              " receipt="+p3[1]+" provider=NO whole=NO",flush=True)
        return 0
    except BaseException as exc:
        # A known read-only refusal may retire exact original descriptors,
        # without touching a successor; ambiguous child/descriptor/output
        # lifecycle is sticky UNKNOWN. Never report natural0 on SystemExit.
        authority_unknown=authority_module is not None and isinstance(exc,authority_module.Unknown)
        if MUTATED or isinstance(exc,(Unknown,SystemExit)) or authority_unknown or (reader is not None and reader.active):
            raise Unknown("hosted-owner-unknown") from None
        try:retire()
        except BaseException:raise Unknown("hosted-owner-retirement-unknown") from None
        if isinstance(exc,Refusal) or (authority_module is not None and isinstance(exc,authority_module.Refusal)):
            label=str(exc);label=label if re.fullmatch(r"[a-z0-9-]{1,80}",label) else "typed-refusal"
            print("FLITZ_RAM_FIXED7_HOSTED HOLD phase="+PHASE+" reason="+label+" successor=NO",flush=True)
            return 78
        raise Unknown("hosted-owner-unexpected") from None


if __name__=="__main__":
    try:
        need(len(sys.argv)==2 and sys.argv[1] in ("--authority","--verify"),"hosted-mode")
        result=actual_main(sys.argv[1][2:])
        need(type(result) is int and result in (0,78),"hosted-known-exit")
    except Refusal:
        print("FLITZ_RAM_FIXED7_HOSTED HOLD phase="+PHASE+" successor=NO",flush=True);result=78
    except BaseException:
        try:print("FLITZ_RAM_FIXED7_HOSTED UNKNOWN phase="+PHASE+" successor=NO",flush=True)
        finally:os._exit(79)
    raise SystemExit(result)
