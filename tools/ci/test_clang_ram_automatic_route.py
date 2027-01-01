"""Invented source-only route controls; no Git, process, scanner or upload."""

import hashlib
import json
import unittest

from tools.ci import clang_ram_automatic_route as route
from tools.ci import clang_ram_direct_material as material


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")


def blob(kind, raw):
    return hashlib.sha256(kind + b" " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def shape(names):
    return hashlib.sha256(canonical([[name, "100644"] for name in sorted(names)])).hexdigest()


def invented_tree(bodies):
    # Independent literal raw native tree assembly, not the candidate parser.
    entries = {}
    dirs = {""}
    for path, data in bodies.items():
        parent, _, name = path.rpartition("/")
        oid = blob(b"blob", data)
        entries[path] = ("100644", "blob", oid)
        while parent:
            dirs.add(parent)
            parent = parent.rpartition("/")[0]
    for directory in sorted(dirs, key=lambda x: (x.count("/"), bool(x), x), reverse=True):
        direct = []
        for path, (mode, kind, oid) in entries.items():
            parent, _, name = path.rpartition("/")
            if parent == directory:
                key = name + ("/" if kind == "tree" else "")
                prefix = "40000" if kind == "tree" else mode
                direct.append((key, prefix.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(oid)))
        raw = b"".join(row for _, row in sorted(direct))
        digest = blob(b"tree", raw)
        if directory:
            entries[directory] = ("040000", "tree", digest)
        else:
            root = digest
    rows = b"".join(
        (mode + " " + kind + " " + oid + "\t" + path).encode() + b"\0"
        for path, (mode, kind, oid) in sorted(entries.items())
    )
    return root, rows


def _native_cap_bodies(case):
    """Fixed invented native row fixture bodies, independent of the gate."""
    if case in ("N526_HISTORICAL", "N768_FLAT", "N769_FLAT", "N832_FLAT"):
        count = {"N526_HISTORICAL": 526, "N768_FLAT": 768, "N769_FLAT": 769, "N832_FLAT": 832}[case]
        return {f"role{index:04d}.txt": b"synthetic row\n" for index in range(count)}
    if case in ("N769_ONE_DIR", "N832_64_DIRS", "N833_65_DIRS"):
        directories = {"N769_ONE_DIR": 1, "N832_64_DIRS": 64, "N833_65_DIRS": 65}[case]
        return {
            (f"d{index:03d}/" if index < directories else "") + f"role{index:04d}.txt": b"native metadata row\n"
            for index in range(768)
        }
    if case in ("N832_LONG_512_PATH", "N833_LONG_512_PATH"):
        result = {}
        for group in range(16):
            parts = [f"d{group:02d}" + "a" * 117, "b" * 120, "c" * 120, "d" * 120]
            for member in range(48):
                path = "/".join(parts + [f"f{member:03d}" + "x" * 20 + ".txt"])
                if case == "N833_LONG_512_PATH" and group == 0 and member == 0:
                    path = "extra/role0000.txt"
                result[path] = b"long native row\n"
        return result
    if case in ("N512_PATH", "N513_PATH"):
        extent = 512 if case == "N512_PATH" else 513
        path = "/".join(["a" * 120, "b" * 120, "c" * 120, "d" * 120, "x" * (extent - 488) + ".txt"])
        return {path: b"max path\n"}
    raise AssertionError("unknown frozen native cap fixture")


def _native_cap_pin(raw):
    framed = b"blob " + str(len(raw)).encode() + b"\x00" + raw
    return (
        len(raw),
        hashlib.sha256(raw).hexdigest(),
        hashlib.sha1(framed, usedforsecurity=False).hexdigest(),
        hashlib.sha256(framed).hexdigest(),
    )


def commit(tree, parents=(), marker="a"):
    return (
        "tree "
        + tree
        + "\n"
        + "".join("parent " + parent + "\n" for parent in parents)
        + "author Invented <fixture@example.invalid> 1 +0000\n"
        + "committer Invented <fixture@example.invalid> 1 +0000\n\n"
        + marker
        + "\n"
    ).encode()


def policy_for(names, prior=None):
    value = {
        "schema": route.SCHEMA,
        "current_shape_sha256": shape(names),
        "selected_roles": list(route.SELECTED),
        "gate_inputs": list(route.GATE_INPUTS),
        "doc_only": list(route.DOC_ONLY),
        "transition": None,
    }
    if prior is not None:
        value["transition"] = {
            "before_shape_sha256": shape(prior),
            "current_shape_sha256": shape(names),
            "added": sorted(set(names) - set(prior)),
            "removed": sorted(set(prior) - set(names)),
        }
    return value


def fixture(edits, *, transition=False, omit_policy_change=False, mutate_policy=None):
    names = set(route.SELECTED + route.GATE_INPUTS + route.DOC_ONLY)
    names.update(("research/outside.cpp", "private-invented.txt"))
    previous = {name: ("original:" + name + "\n").encode() for name in names}
    previous[route.MATERIAL] = b"invented material binder input\n"
    previous[route.POLICY] = canonical(policy_for(previous))
    current = dict(previous)
    for name, body in edits.items():
        if body is None:
            current.pop(name)
        else:
            current[name] = body
    if transition or mutate_policy is not None:
        proposed = policy_for(current, previous if transition else None)
        if mutate_policy is not None:
            mutate_policy(proposed)
        current[route.POLICY] = canonical(proposed)
    if omit_policy_change:
        previous[route.POLICY] = current[route.POLICY]
    prior_tree, prior_rows = invented_tree(previous)
    prior_commit = commit(prior_tree)
    before = blob(b"commit", prior_commit)
    tree, rows = invented_tree(current)
    now = commit(tree, [before], marker="b")
    head = blob(b"commit", now)
    changed = sorted(name for name in set(previous) | set(current) if previous.get(name) != current.get(name))
    conventional = sorted(name for name in current if name.endswith((".cpp", ".hpp")))
    return {
        "head": head,
        "before": before,
        "current_commit": now,
        "previous_commit": prior_commit,
        "current_tree_raw": rows,
        "previous_tree_raw": prior_rows,
        "changed_raw": ("\0".join(changed) + "\0").encode() if changed else b"",
        "route_raw": current[route.POLICY],
        "material_raw": current[route.MATERIAL],
        "conventional": conventional,
        "material": material,
    }


def environment():
    return {
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux",
        "RUNNER_ARCH": "X64",
        "GITHUB_REPOSITORY": route.REPOSITORY,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_ACTOR": "strmt7",
        "GITHUB_TRIGGERING_ACTOR": "strmt7",
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_JOB": route.JOB,
        "GITHUB_RUN_ATTEMPT": "1",
        "FLITZ_CALIBRATION_PUBLIC": "public:false",
        "FLITZ_RAM_AUTOMATIC_SCOPE": route.SCOPE,
        "GITHUB_WORKFLOW_REF": route.REPOSITORY + "/" + route.WORKFLOW + "@refs/heads/main",
        "GITHUB_SHA": "a" * 64,
        "GITHUB_WORKFLOW_SHA": "a" * 64,
        "EXPECTED_HEAD": "a" * 64,
        "FLITZ_AUTO_EXPECTED_BEFORE": "b" * 64,
        "GITHUB_RUN_ID": "7",
    }


def event():
    row = {"id": "a" * 64, "distinct": True}
    return {
        "repository": {"full_name": route.REPOSITORY, "visibility": "public", "private": False},
        "sender": {"login": "strmt7"},
        "ref": "refs/heads/main",
        "before": "b" * 64,
        "after": "a" * 64,
        "created": False,
        "deleted": False,
        "forced": False,
        "commits": [dict(row)],
        "head_commit": dict(row),
    }


# Exact current path metadata only; every fixture body below is invented.
P0_ROUTE_BEFORE_PATHS = """.gitattributes
.github/dependabot.yml
.github/gitleaks.toml
.github/pull_request_template.md
.github/requirements/requirements-cmake-lint-linux.txt
.github/requirements/requirements-ruff-linux.txt
.github/requirements/requirements-zizmor-linux.txt
.github/workflows/clang-ram-automatic-scoped.yml
.github/workflows/clang-ram-direct-command.yml
.github/workflows/dependency-review.yml
.github/workflows/flitz-adaptive-arena-self-residency.yml
.github/workflows/flitz-adaptive-ingest-native-cng.yml
.github/workflows/flitz-adaptive-page-cpu-controls.yml
.github/workflows/flitz-cmake-lint.yml
.github/workflows/flitz-cng-aead-known-answer.yml
.github/workflows/flitz-code-alert-counts.yml
.github/workflows/flitz-code-alert-rule-counts.yml
.github/workflows/flitz-codeql-source.yml
.github/workflows/flitz-d3d12-recorder-compile-only.yml
.github/workflows/flitz-d3d12-tile-dxc-compile-listing-pulse.yml
.github/workflows/flitz-d3d12-tile-dxc-compile-listing.yml
.github/workflows/flitz-d3d12-warp-dxc-cohort.yml
.github/workflows/flitz-d3d12-warp-operation-ladder.yml
.github/workflows/flitz-d3d12-warp-selected-qualification.yml
.github/workflows/flitz-d3d12-warp-stock-metadata.yml
.github/workflows/flitz-dependency-inventory.yml
.github/workflows/flitz-mandatory-development-tools.yml
.github/workflows/flitz-owned-buffer-controls.yml
.github/workflows/flitz-private-history-identity-proof.yml
.github/workflows/flitz-ram-clang-containment-stock-metadata.yml
.github/workflows/flitz-ram-cmake-inert-fd-bootstrap.yml
.github/workflows/flitz-ram-cmake-m0-fixed21-package-provenance.yml
.github/workflows/flitz-ram-cmake-m0-hosted-interpreter-metadata.yml
.github/workflows/flitz-ram-cmake-native-stock-metadata.yml
.github/workflows/flitz-ram-cmake-native-stock-own-child-metadata.yml
.github/workflows/flitz-ram-existing-two-configure-pulse.yml
.github/workflows/flitz-ram-fixed3-hosted-stock-observation.yml
.github/workflows/flitz-ram-fixed7-configure-pulse.yml
.github/workflows/flitz-ram-fixed7-configured-analysis-pulse.yml
.github/workflows/flitz-ram-fl11-file-acl-pe-neutral.yml
.github/workflows/flitz-ram-owned-hybrid-cmake-alternative.yml
.github/workflows/flitz-ram-owned-hybrid-cmake-stock.yml
.github/workflows/flitz-ram-private-win32-pressure-header-metadata.yml
.github/workflows/flitz-ram-r7a-dxil-loader-metadata.yml
.github/workflows/flitz-ram-r7a-dxil-native-compile.yml
.github/workflows/flitz-ram-r7a-dxil-native-link.yml
.github/workflows/flitz-ram-r7a-dxil-stock-metadata.yml
.github/workflows/flitz-ram-r7a-inert-pe-candidate-pure.yml
.github/workflows/flitz-ram-r7a-inert-pe-partial-pure.yml
.github/workflows/flitz-ram-r7a-inert-pe-stock-graph.yml
.github/workflows/flitz-ram-r7a-terminal-schema-pure.yml
.github/workflows/flitz-ram-r7c-native-compile-only.yml
.github/workflows/flitz-ram-r7c-native-fxc-import-metadata.yml
.github/workflows/flitz-ram-r7c-native-fxc-metadata.yml
.github/workflows/flitz-ram-r7c-native-link-metadata.yml
.github/workflows/flitz-ram-r7c-native-signature-dependency-metadata.yml
.github/workflows/flitz-ram-r7c-native-signature-json-declarations.yml
.github/workflows/flitz-ram-r7c-native-stock-headers.yml
.github/workflows/flitz-ram-r7c-selected-target-declaration-metadata.yml
.github/workflows/flitz-ram-r7c-selected-target-declaration-neutral.yml
.github/workflows/flitz-ram-vclibs-b1a-pure.yml
.github/workflows/flitz-ram-wintrust-fixed3-export-decl-neutral.yml
.github/workflows/flitz-ram-wintrust-retained-subownership-neutral.yml
.github/workflows/flitz-ruff.yml
.github/workflows/flitz-security-coverage-receipt.yml
.github/workflows/flitz-store-native-stock-s0-managed-metadata.yml
.github/workflows/flitz-store-preflight.yml
.github/workflows/flitz-workflow-lint.yml
.github/workflows/flitz-workflow-security.yml
.github/workflows/p0-private-cpu-exe-engineering.yml
.github/workflows/p0-private-cpu-exe-stock.yml
.github/workflows/p0-private-cpu-macro-preprocess.yml
.github/workflows/p0-private-cpu-stock-metadata.yml
.github/workflows/source-evidence.yml
.ruff.toml
AGENTS.md
CONTRIBUTING.md
LICENSE
LICENSES/AGPL-3.0.txt
LICENSES/Flitz-Noncommercial-1.0.txt
LICENSING.md
README.md
RELEASE-DEPENDENCIES.md
SECURITY.md
docs/OSV-RELEASE-COVERAGE.md
docs/README.md
docs/STORE_ENTITLEMENT_READINESS.md
docs/STORE_PRIVACY_READINESS.md
docs/STORE_WACK_READINESS.md
docs/STORE_ZERO_FEE_DRIVER_EVIDENCE.md
docs/brand/flitzram-cover-dark.svg
docs/brand/flitzram-cover-light.svg
docs/security-reviews/flitz-shared-source-assurance.md
include/flitz/commerce/store_entitlement_adapter_r0.hpp
include/flitz/commerce/store_entitlement_gate.hpp
include/flitz/commerce/store_feature_policy.hpp
include/flitz/commerce/store_product_operation_policy_r0.hpp
include/flitz/commerce/store_provider_owner_model.hpp
include/flitz/research/aead_envelope_preflight.hpp
research/adaptive_page/README.md
research/adaptive_page/Test-AdaptivePageControls.ps1
research/adaptive_page/adaptive_page.hpp
research/adaptive_page/adaptive_page_contract.cpp
research/adaptive_page/arena_ingest_contract_tests.hpp
research/adaptive_page/arena_ingest_fixture.hpp
research/adaptive_page/dedup/CMakeLists.txt
research/adaptive_page/dedup/README.md
research/adaptive_page/dedup/deduplicated_adaptive_arena.hpp
research/adaptive_page/dedup/deduplicated_adaptive_arena_contract.cpp
research/adaptive_page/dedup/fixture-prereg.json
research/adaptive_page/dedup/run_fixture.py
research/adaptive_page/gpu_compact_d3d12.hpp
research/adaptive_page/gpu_compact_predecessor.hlsl
research/adaptive_page/gpu_compact_predecessor.hpp
research/adaptive_page/gpu_compact_predecessor_contract.cpp
research/adaptive_page/gpu_compact_recording_compile_only.cpp
research/adaptive_page/gpu_compact_warp_dxc_cohort.cpp
research/adaptive_page/gpu_compact_warp_ladder.cpp
research/adaptive_page/gpu_compact_warp_ladder_canary.hlsl
research/adaptive_page/gpu_compact_warp_parity.cpp
research/adaptive_page/ingest_cng_sha256.hpp
research/adaptive_page/lane_lag/CMakeLists.txt
research/adaptive_page/lane_lag/README.md
research/adaptive_page/lane_lag/fixture-prereg.json
research/adaptive_page/lane_lag/neutral-expected-transform-digests.json
research/adaptive_page/lane_lag_equivalence/CMakeLists.txt
research/adaptive_page/lane_lag_equivalence/README.md
research/adaptive_page/lane_lag_equivalence_provider_join_v1_tests.cpp
research/adaptive_page/lane_lag_equivalence_v1.hpp
research/adaptive_page/lane_lag_equivalence_v1_tests.cpp
research/adaptive_page/lane_lag_page.hpp
research/adaptive_page/lane_lag_page_controls.hpp
research/adaptive_page/lane_lag_page_fixture.cpp
research/adaptive_page/lane_lag_page_samples.hpp
research/adaptive_page/link_peer.cpp
research/adaptive_page/owned_adaptive_anchor_pool_contract.cpp
research/adaptive_page/owned_adaptive_arena.hpp
research/adaptive_page/owned_adaptive_arena_contract.cpp
research/adaptive_page/owned_adaptive_buffer.hpp
research/adaptive_page/owned_adaptive_buffer_contract.cpp
research/adaptive_page/owned_adaptive_ingest.hpp
research/adaptive_page/owned_adaptive_ingest_cng_contract.cpp
research/adaptive_page/owned_adaptive_ingest_contract.cpp
research/adaptive_page/owned_adaptive_page.hpp
research/adaptive_page/owned_adaptive_page_contract.cpp
research/adaptive_page/tier_fixture.cpp
research/adaptive_page/word_fixture.cpp
research/adaptive_page/word_page.hpp
research/aead/README.md
research/aead/cng_aes_gcm_known_answer.cpp
research/common_cpu_block/CMakeLists.txt
research/common_cpu_block/README.md
research/common_cpu_block/block_codec_v1.cpp
research/common_cpu_block/block_codec_v1.hpp
research/common_cpu_block/block_codec_v1_exact_rank_candidate.cpp
research/common_cpu_block/block_codec_v1_exact_rank_candidate.hpp
research/common_cpu_block/block_codec_v1_exact_rank_candidate_tests.cpp
research/common_cpu_block/block_codec_v1_fast_nomatch.hpp
research/common_cpu_block/block_codec_v1_fast_nomatch_tests.cpp
research/common_cpu_block/block_codec_v1_public_consumer.cpp
research/common_cpu_block/block_codec_v1_test_fixtures.hpp
research/common_cpu_block/block_codec_v1_tests.cpp
research/common_cpu_block/block_codec_v1_wire.hpp
research/common_cpu_block/exact_rank_standalone/CMakeLists.txt
research/common_cpu_block/exact_rank_standalone/README.md
research/common_cpu_block/owned_paid_record_lane_v1.cpp
research/common_cpu_block/owned_paid_record_lane_v1.hpp
research/common_cpu_block/owned_stable_radix_graph.hpp
research/common_cpu_block/owned_stable_radix_graph_tests.cpp
research/common_cpu_block/owned_stable_radix_predecessor.hpp
research/common_cpu_block/owned_stable_radix_predecessor_tests.cpp
research/common_cpu_block/test_owned_paid_record_lane_v1.cpp
research/decimal_lane/README.md
research/decimal_lane/adaptive_context/README.md
research/decimal_lane/adaptive_context/adaptive_context_frame.hpp
research/decimal_lane/adaptive_context/adaptive_context_frame_oracle.hpp
research/decimal_lane/adaptive_context/adaptive_context_frame_tests.cpp
research/decimal_lane/adaptive_context/adaptive_context_oracle.hpp
research/decimal_lane/adaptive_context/adaptive_context_oracle_tests.cpp
research/decimal_lane/adaptive_context/adaptive_context_reference.hpp
research/decimal_lane/adaptive_context/adaptive_context_reference_tests.cpp
research/decimal_lane/adaptive_context/gpu_shape/README.md
research/decimal_lane/adaptive_context/gpu_shape/adaptive_predictor_gpu_shape.hpp
research/decimal_lane/adaptive_context/gpu_shape/adaptive_predictor_gpu_shape_tests.cpp
research/decimal_lane/adaptive_context/gpu_shape/adaptive_probability_shader.hlsl
research/decimal_lane/adaptive_context/gpu_shape/adaptive_shader_dispatch_ledger.hpp
research/decimal_lane/adaptive_context/gpu_shape/adaptive_shader_dispatch_ledger_tests.cpp
research/decimal_lane/adaptive_context/phrase_dependency_profile.hpp
research/decimal_lane/adaptive_surrogate_plan/README.md
research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan.hpp
research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan_large_oracle.hpp
research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan_oracle.hpp
research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan_tests.cpp
research/decimal_lane/byte_rank_permutation/byte_rank_frame.hpp
research/decimal_lane/byte_rank_permutation/byte_rank_oracle.hpp
research/decimal_lane/byte_rank_permutation/byte_rank_permutation.hpp
research/decimal_lane/byte_rank_permutation/byte_rank_tests.cpp
research/decimal_lane/causal_literal_rank/README.md
research/decimal_lane/causal_literal_rank/causal_literal_rank.hpp
research/decimal_lane/causal_literal_rank/causal_literal_rank_oracle.hpp
research/decimal_lane/causal_literal_rank/causal_literal_rank_tests.cpp
research/decimal_lane/causal_literal_rank/rpl_full_plan_compare_tests.cpp
research/decimal_lane/context_rank/README.md
research/decimal_lane/context_rank/context_rank_frame.hpp
research/decimal_lane/context_rank/context_rank_frame_oracle.hpp
research/decimal_lane/context_rank/context_rank_frame_tests.cpp
research/decimal_lane/context_rank/context_rank_oracle.hpp
research/decimal_lane/context_rank/context_rank_reference.hpp
research/decimal_lane/context_rank/context_rank_tests.cpp
research/decimal_lane/context_rank/cr_jl_oracle.hpp
research/decimal_lane/context_rank/cr_jl_reference.hpp
research/decimal_lane/context_rank/cr_jl_tests.cpp
research/decimal_lane/context_rank/cr_jl_types.hpp
research/decimal_lane/context_rank/cr_joint_literal_frame.hpp
research/decimal_lane/context_rank/cr_joint_literal_frame_oracle.hpp
research/decimal_lane/context_rank/cr_joint_literal_frame_tests.cpp
research/decimal_lane/context_rank/cr_joint_residual_dev/CMakeLists.txt
research/decimal_lane/context_rank/cr_joint_residual_frame.hpp
research/decimal_lane/context_rank/cr_joint_residual_frame_oracle.hpp
research/decimal_lane/context_rank/cr_joint_residual_frame_tests.cpp
research/decimal_lane/context_rank/cr_joint_residual_oracle.hpp
research/decimal_lane/context_rank/cr_joint_residual_reference.hpp
research/decimal_lane/context_rank/cr_joint_residual_tests.cpp
research/decimal_lane/context_rank/cr_joint_schedule_frame.hpp
research/decimal_lane/context_rank/cr_joint_schedule_frame_oracle.hpp
research/decimal_lane/context_rank/cr_joint_schedule_frame_tests.cpp
research/decimal_lane/context_rank/cr_joint_schedule_oracle.hpp
research/decimal_lane/context_rank/cr_joint_schedule_reference.hpp
research/decimal_lane/context_rank/cr_joint_schedule_tests.cpp
research/decimal_lane/context_rank/cr_joint_tail_frame.hpp
research/decimal_lane/context_rank/cr_joint_tail_frame_oracle.hpp
research/decimal_lane/context_rank/cr_joint_tail_frame_tests.cpp
research/decimal_lane/context_rank/cr_jt_oracle.hpp
research/decimal_lane/context_rank/cr_jt_reference.hpp
research/decimal_lane/context_rank/cr_jt_tests.cpp
research/decimal_lane/context_rank/cr_jt_types.hpp
research/decimal_lane/decimal_digit_lane.py
research/decimal_lane/distance_class/README.md
research/decimal_lane/distance_class/distance_class_frame.hpp
research/decimal_lane/distance_class/distance_class_frame_oracle.hpp
research/decimal_lane/distance_class/distance_class_frame_tests.cpp
research/decimal_lane/distance_class/distance_class_oracle.hpp
research/decimal_lane/distance_class/distance_class_reference.hpp
research/decimal_lane/distance_class/distance_class_reference_tests.cpp
research/decimal_lane/distance_tail_stripe/README.md
research/decimal_lane/distance_tail_stripe/distance_tail_stripe.hpp
research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame.hpp
research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame_oracle.hpp
research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame_tests.cpp
research/decimal_lane/distance_tail_stripe/distance_tail_stripe_oracle.hpp
research/decimal_lane/distance_tail_stripe/distance_tail_stripe_tests.cpp
research/decimal_lane/lag_context/lag_context_oracle.hpp
research/decimal_lane/lag_context/lag_context_reference.hpp
research/decimal_lane/lag_context/lag_context_tests.cpp
research/decimal_lane/lag_context/lc_full_plan_compare_reference.hpp
research/decimal_lane/lag_context/lc_full_plan_compare_tests.cpp
research/decimal_lane/lag_context/lc_full_plan_sink_contract_tests.cpp
research/decimal_lane/mixed_decimal_run.py
research/decimal_lane/origin_motif/README.md
research/decimal_lane/origin_motif/origin_motif.hpp
research/decimal_lane/origin_motif/origin_motif_tests.cpp
research/decimal_lane/run_fixture.py
research/decimal_lane/semantic_literal/README.md
research/decimal_lane/semantic_literal/semantic_literal_frame.hpp
research/decimal_lane/semantic_literal/semantic_literal_frame_oracle.hpp
research/decimal_lane/semantic_literal/semantic_literal_frame_tests.cpp
research/decimal_lane/semantic_literal/semantic_literal_oracle.hpp
research/decimal_lane/semantic_literal/semantic_literal_reference.hpp
research/decimal_lane/semantic_literal/semantic_literal_tests.cpp
research/decimal_lane/t21_a_adaptive_context_comparison.md
research/decimal_lane/t21_a_new_chronology_comparison.md
research/decimal_lane/t21_c_comparison.md
research/decimal_lane/t21_clean_dev/CMakeLists.txt
research/decimal_lane/t21_cr_sl_new_chronology_comparison.md
research/decimal_lane/t21_d_distance_class_comparison.md
research/decimal_lane/t21_lc_fixed_synthetic_full_plan_comparison.md
research/decimal_lane/t21_pq_distance_tail_comparison.md
research/decimal_lane/t21_r_alternate_plan_new_chronology_comparison.md
research/decimal_lane/t21_s_standard_comparison.md
research/decimal_lane/tagged_context/README.md
research/decimal_lane/tagged_context/tagged_context_oracle.hpp
research/decimal_lane/tagged_context/tagged_context_reference.hpp
research/decimal_lane/tagged_context/tagged_context_tests.cpp
research/decimal_lane/tagged_context/tagged_direct_frame.hpp
research/decimal_lane/tagged_context/tagged_direct_frame_oracle.hpp
research/decimal_lane/tagged_context/tagged_direct_frame_tests.cpp
research/decimal_lane/tail_significance/README.md
research/decimal_lane/tail_significance/tail_significance_frame.hpp
research/decimal_lane/tail_significance/tail_significance_frame_oracle.hpp
research/decimal_lane/tail_significance/tail_significance_frame_tests.cpp
research/decimal_lane/tail_significance/tail_significance_oracle.hpp
research/decimal_lane/tail_significance/tail_significance_reference.hpp
research/decimal_lane/tail_significance/tail_significance_tests.cpp
research/decimal_lane/test_decimal_digit_lane.py
research/decimal_lane/test_mixed_decimal_run.py
research/owned_buffer/README.md
research/owned_buffer/check_owned_result.ps1
research/owned_buffer/check_u1_observe.py
research/owned_buffer/contract_tests.cpp
research/owned_buffer/owned_pool.hpp
research/owned_buffer/owned_unit.hpp
research/owned_buffer/pool_tests.cpp
research/owned_buffer/test_owned_result.ps1
research/owned_buffer/u1_control.cpp
research/owned_buffer/u1_observe.cpp
research/owned_buffer/u1_owners.hpp
research/owned_buffer/xpress_smoke.cpp
research/private_app_cpu/README.md
research/private_app_cpu/build_graph/ram_private_cpu_graph.py
research/private_app_cpu/build_graph/ram_private_cpu_macro_probe.cpp.in
research/private_app_cpu/build_graph/test_ram_private_cpu_graph.py
research/private_app_cpu/common_block_store/batch_read_v1_test_probe.hpp
research/private_app_cpu/common_block_store/batch_read_v1_tests.cpp
research/private_app_cpu/common_block_store/block_store_v1.cpp
research/private_app_cpu/common_block_store/block_store_v1.hpp
research/private_app_cpu/common_block_store/block_store_v1_test_probe.hpp
research/private_app_cpu/common_block_store/block_store_v1_tests.cpp
research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.cpp
research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.hpp
research/private_app_cpu/common_block_store/pressure_snapshot_access_v1_test_probe.hpp
research/private_app_cpu/common_block_store/pressure_snapshot_access_v1_tests.cpp
research/private_app_cpu/common_block_store/pressure_store_v1.cpp
research/private_app_cpu/common_block_store/pressure_store_v1.hpp
research/private_app_cpu/common_block_store/pressure_store_v1_tests.cpp
research/private_app_cpu/common_block_store/snapshot_delta_v1.cpp
research/private_app_cpu/common_block_store/snapshot_delta_v1.hpp
research/private_app_cpu/common_block_store/snapshot_delta_v1_test_probe.hpp
research/private_app_cpu/common_block_store/snapshot_delta_v1_tests.cpp
research/private_app_cpu/common_block_store/snapshot_manifest_v1.cpp
research/private_app_cpu/common_block_store/snapshot_manifest_v1.hpp
research/private_app_cpu/common_block_store/snapshot_manifest_v1_test_probe.hpp
research/private_app_cpu/common_block_store/snapshot_manifest_v1_tests.cpp
research/private_app_cpu/common_block_store/win32_pressure_sample_model.hpp
research/private_app_cpu/common_block_store/win32_pressure_sample_model_tests.cpp
research/private_app_cpu/common_block_store/win32_pressure_session_v1.cpp
research/private_app_cpu/common_block_store/win32_pressure_session_v1.hpp
research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt
research/private_app_cpu/owned_buffer_standalone/README.md
research/private_app_cpu/owned_buffer_workspace_ledger_prefix_tests.cpp
research/private_app_cpu/owned_buffer_workspace_v1.hpp
research/private_app_cpu/owned_buffer_workspace_v1_tests.cpp
research/private_app_cpu/owned_clean_phrase/CMakeLists.txt
research/private_app_cpu/owned_clean_phrase/compact_dev/CMakeLists.txt
research/private_app_cpu/owned_clean_phrase/entropy_proxy_dev/CMakeLists.txt
research/private_app_cpu/owned_clean_phrase/monotone/CMakeLists.txt
research/private_app_cpu/owned_clean_phrase/owned_compact_discovery.hpp
research/private_app_cpu/owned_clean_phrase/owned_compact_discovery_test_helper.hpp
research/private_app_cpu/owned_clean_phrase/owned_compact_discovery_tests.cpp
research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_monotone.hpp
research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_monotone_tests.cpp
research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan.hpp
research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan_oracle.hpp
research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan_tests.cpp
research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_work_scale.hpp
research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_work_scale_tests.cpp
research/private_app_cpu/owned_clean_phrase/owned_exact_rank_ladder.hpp
research/private_app_cpu/owned_clean_phrase/owned_exact_rank_ladder_tests.cpp
research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp
research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives_tests.cpp
research/private_app_cpu/owned_clean_phrase/owned_suffix_proof.hpp
research/private_app_cpu/owned_clean_phrase/owned_suffix_proof_test_helper.hpp
research/private_app_cpu/owned_clean_phrase/owned_suffix_proof_tests.cpp
research/private_app_cpu/owned_clean_phrase/owned_suffix_selector.hpp
research/private_app_cpu/owned_clean_phrase/owned_suffix_selector_tests.cpp
research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp
research/private_app_cpu/owned_clean_phrase/owned_wire_primitives.hpp
research/private_app_cpu/owned_clean_phrase/selector_dev/CMakeLists.txt
research/private_app_cpu/owned_clean_phrase/suffix_dev/CMakeLists.txt
research/private_app_cpu/owned_clean_phrase/work_scale/CMakeLists.txt
research/private_app_cpu/owned_dataset_file_bridge.hpp
research/private_app_cpu/owned_dataset_file_bridge_linux.hpp
research/private_app_cpu/owned_dataset_file_bridge_linux_tests.cpp
research/private_app_cpu/owned_dataset_file_bridge_tests.cpp
research/private_app_cpu/owned_dataset_session.hpp
research/private_app_cpu/owned_dataset_session_tests.cpp
research/private_app_cpu/owned_hybrid_block.hpp
research/private_app_cpu/owned_hybrid_block_allocation_fault_fixture.cpp
research/private_app_cpu/owned_hybrid_block_allocation_fault_hook.cpp
research/private_app_cpu/owned_hybrid_block_tests.cpp
research/private_app_cpu/owned_hybrid_facade/CMakeLists.txt
research/private_app_cpu/owned_hybrid_facade/owned_hybrid_facade_gate.hpp
research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api.cpp
research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api.hpp
research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api_tests.cpp
research/private_app_cpu/owned_hybrid_research/CMakeLists.txt
research/private_app_cpu/owned_v2_geometry/owned_v2_record.hpp
research/private_app_cpu/owned_v3/CMakeLists.txt
research/private_app_cpu/owned_v3/owned_v3_api.cpp
research/private_app_cpu/owned_v3/owned_v3_api.hpp
research/private_app_cpu/owned_v3/owned_v3_codec.hpp
research/private_app_cpu/owned_v3/owned_v3_owner_tests.cpp
research/private_app_cpu/owned_v3/owned_v3_record.hpp
research/private_app_cpu/owned_v3/owned_v3_record_tests.cpp
research/private_app_cpu/owned_v3_dataset/CMakeLists.txt
research/private_app_cpu/owned_v3_dataset/owned_v3_dataset_api.cpp
research/private_app_cpu/owned_v3_dataset/owned_v3_dataset_api.hpp
research/private_app_cpu/owned_v3_dataset/owned_v3_dataset_tests.cpp
research/private_app_cpu/owned_workspace_app_v1.hpp
research/private_app_cpu/owned_workspace_app_v1_tests.cpp
research/private_app_cpu/owned_workspace_app_win32.cpp
research/private_app_cpu/pressure_workspace_gui_fake_transport_v1.hpp
research/private_app_cpu/pressure_workspace_gui_fake_transport_v1_tests.cpp
research/private_app_cpu/pressure_workspace_gui_mailbox_v1.hpp
research/private_app_cpu/pressure_workspace_gui_mailbox_v1_tests.cpp
research/private_app_cpu/pressure_workspace_gui_model_v1.hpp
research/private_app_cpu/pressure_workspace_gui_model_v1_tests.cpp
research/private_app_cpu/pressure_workspace_gui_native_shaped_ops_v1.hpp
research/private_app_cpu/pressure_workspace_gui_native_shaped_ops_v1_tests.cpp
research/private_app_cpu/pressure_workspace_gui_native_transport_policy_v1.hpp
research/private_app_cpu/pressure_workspace_gui_native_transport_policy_v1_tests.cpp
research/private_app_cpu/pressure_workspace_v1.cpp
research/private_app_cpu/pressure_workspace_v1.hpp
research/private_app_cpu/pressure_workspace_v1_tests.cpp
research/private_app_cpu/pressure_workspace_worker_v1_detail.hpp
research/private_app_cpu/pressure_workspace_worker_v1_tests.cpp
research/private_app_cpu/pressure_workspace_worker_v1_win32.hpp
research/private_app_cpu/private_workspace_command_v1.cpp
research/private_app_cpu/private_workspace_command_v1.hpp
research/private_app_cpu/private_workspace_v1.cpp
research/private_app_cpu/private_workspace_v1.hpp
research/private_app_cpu/private_workspace_v1_cli.cpp
research/private_app_cpu/private_workspace_v1_tests.cpp
research/private_app_cpu/ram_private_cpu_gui_win32.cpp
research/private_app_cpu/ram_private_cpu_harness.hpp
research/private_app_cpu/ram_private_cpu_harness_tests.cpp
research/private_app_cpu/ram_private_cpu_main.cpp
research/private_app_cpu/ram_private_cpu_view_model.hpp
research/private_app_cpu/ram_private_cpu_view_model_tests.cpp
research/private_app_cpu/ram_private_cpu_worker_bridge.hpp
research/private_app_cpu/ram_private_cpu_worker_bridge_tests.cpp
research/private_app_cpu/ram_private_cpu_worker_win32.hpp
research/private_app_cpu/volatile_sparse_volume_r0.hpp
research/private_app_cpu/volatile_sparse_volume_r0_tests.cpp
research/self_residency/README.md
research/self_residency/a6_full_zero_producer.cpp
research/self_residency/a6_full_zero_verify.py
research/self_residency/a6_full_zero_verify_tests.py
research/self_residency/a6_private_producer_component_tests.cpp
research/self_residency/a6_private_producer_reference.hpp
research/self_residency/a6_wire_geometry.hpp
research/self_residency/a6_wire_geometry_tests.cpp
research/self_residency/adaptive_arena_self_residency.cpp
research/self_residency/arena.hpp
research/self_residency/arena_controls.cpp
research/self_residency/frm1_wire_contract.cpp
research/self_residency/probe.hpp
research/self_residency/region_tests.cpp
research/tile_rank/CMakeLists.txt
research/tile_rank/README.md
research/tile_rank/authority/CMakeLists.txt
research/tile_rank/authority/README.md
research/tile_rank/authority/file_owner/CMakeLists.txt
research/tile_rank/authority/file_owner/README.md
research/tile_rank/authority/file_owner/file_owner.hpp
research/tile_rank/authority/file_owner/file_owner_contract_tests.cpp
research/tile_rank/authority/file_owner/fixture.hpp
research/tile_rank/authority/fixed7_bridge/CMakeLists.txt
research/tile_rank/authority/fixed7_bridge/README.md
research/tile_rank/authority/fixed7_bridge/fixed7_acl_shape.hpp
research/tile_rank/authority/fixed7_bridge/fixed7_bytes_sha.hpp
research/tile_rank/authority/fixed7_bridge/fixed7_contract_tests.cpp
research/tile_rank/authority/fixed7_bridge/fixed7_fake_ops.hpp
research/tile_rank/authority/fixed7_bridge/fixed7_fixture_composition.hpp
research/tile_rank/authority/fixed7_bridge/fixed7_fixture_shapes.hpp
research/tile_rank/authority/fixed7_bridge/fixed7_graph.hpp
research/tile_rank/authority/fixed7_bridge/fixed7_ops.hpp
research/tile_rank/authority/fixed7_bridge/fixed7_shapes.hpp
research/tile_rank/authority/native_queue_readback_lifecycle.hpp
research/tile_rank/authority/native_queue_readback_lifecycle_tests.cpp
research/tile_rank/authority/tile_native_authority.hpp
research/tile_rank/authority/tile_native_authority_tests.cpp
research/tile_rank/hardware_r7c/CMakeLists.txt
research/tile_rank/hardware_r7c/README.md
research/tile_rank/hardware_r7c/pe_embedded_range_plan.hpp
research/tile_rank/hardware_r7c/test_pe_embedded_range_plan.cpp
research/tile_rank/hardware_r7c/test_tile_r7c_compiled_declaration.cpp
research/tile_rank/hardware_r7c/tile_r7c_compiled_declaration.hpp
research/tile_rank/hardware_r7c/tile_r7c_fixture.hpp
research/tile_rank/hardware_r7c/tile_r7c_fixture_tests.cpp
research/tile_rank/hardware_r7c/tile_r7c_native_host.cpp
research/tile_rank/hardware_r7c/tile_r7c_native_input.hpp
research/tile_rank/hardware_r7c/tile_r7c_native_input_tests.cpp
research/tile_rank/hardware_r7c/tile_r7c_native_owners.hpp
research/tile_rank/hardware_r7c/wintrust_fixed3_export_decl.hpp
research/tile_rank/hardware_r7c/wintrust_fixed3_export_decl_tests.cpp
research/tile_rank/split16_bridge/CMakeLists.txt
research/tile_rank/split16_bridge/split16_tiny_handoff.hpp
research/tile_rank/split16_bridge/split16_tiny_handoff_tests.cpp
research/tile_rank/split16_bridge/tiny_handoff/CMakeLists.txt
research/tile_rank/split16_predecessor_bridge.hpp
research/tile_rank/split16_predecessor_bridge_tests.cpp
research/tile_rank/tile_dispatch_ledger.hpp
research/tile_rank/tile_dxil_shape.hpp
research/tile_rank/tile_native_validator.hpp
research/tile_rank/tile_native_validator_compile_only.cpp
research/tile_rank/tile_native_validator_link_only.cpp
research/tile_rank/tile_postcompiler_receipt.hpp
research/tile_rank/tile_postcompiler_receipt_tests.cpp
research/tile_rank/tile_rank_shader.hlsl
tests/aead/CMakeLists.txt
tests/aead/README.md
tests/aead_envelope_preflight_tests.cpp
tests/commerce/CMakeLists.txt
tests/commerce/README.md
tests/store_entitlement_adapter_r0_tests.cpp
tests/store_entitlement_gate_tests.cpp
tests/store_feature_policy_tests.cpp
tests/store_product_operation_policy_r0_tests.cpp
tests/store_provider_owner_model_tests.cpp
tools/Test-OwnedBufferControls.ps1
tools/ci/clang_known_calibration.py
tools/ci/clang_l0_dependency_report.py
tools/ci/clang_ram_automatic_child.py
tools/ci/clang_ram_automatic_host.py
tools/ci/clang_ram_automatic_route.py
tools/ci/clang_ram_automatic_route_policy.json
tools/ci/clang_ram_automatic_scoped_sarif.py
tools/ci/clang_ram_direct_analyzer.py
tools/ci/clang_ram_direct_enrollment.json
tools/ci/clang_ram_direct_material.py
tools/ci/clang_ram_publisher_tools.py
tools/ci/clang_sarif_observation.py
tools/ci/fixed7_configure_receipt.py
tools/ci/flitz_automatic_scoped_sarif.py
tools/ci/flitz_clean_shipping_closure.py
tools/ci/flitz_cmake_lint_route.py
tools/ci/flitz_code_alert_counts.py
tools/ci/flitz_code_alert_rule_counts.py
tools/ci/flitz_completed_producer_projection.py
tools/ci/flitz_configured_route_adapter.py
tools/ci/flitz_gitleaks_boundary.py
tools/ci/flitz_license_provenance.py
tools/ci/flitz_mandatory_development_tool_route.py
tools/ci/flitz_mandatory_development_tools.json
tools/ci/flitz_native_coverage_hosted.py
tools/ci/flitz_nested_source_consistency.py
tools/ci/flitz_nested_source_registry.py
tools/ci/flitz_private_store_evidence.py
tools/ci/flitz_producer_custody.py
tools/ci/flitz_ram_completed_producer_bridge.py
tools/ci/flitz_retail_artifact_evidence.py
tools/ci/flitz_retail_source_map.py
tools/ci/flitz_ruff_route.py
tools/ci/flitz_security_coverage.py
tools/ci/flitz_security_current_held.py
tools/ci/flitz_security_current_held_bootstrap.py
tools/ci/flitz_security_current_receipt.py
tools/ci/flitz_security_event_route.py
tools/ci/flitz_security_route.py
tools/ci/flitz_source_policy_v2.py
tools/ci/flitz_store_audit_contract.py
tools/ci/flitz_store_audit_matrix.json
tools/ci/flitz_store_audit_policy.py
tools/ci/flitz_store_audit_security.py
tools/ci/flitz_store_local_msix_profile.py
tools/ci/flitz_store_preflight.py
tools/ci/flitz_store_preflight_hosted.py
tools/ci/flitz_store_preflight_native_route.py
tools/ci/flitz_store_ui_selector.py
tools/ci/flitz_store_wack_metadata.ps1
tools/ci/flitz_store_wack_preflight.py
tools/ci/flitz_unreaped_direct_child.py
tools/ci/flitz_zizmor_scope.py
tools/ci/nested_source_plans/held_security_bootstrap.json
tools/ci/nested_source_plans/registry.json
tools/ci/ram_existing_two_configure_actor.py
tools/ci/ram_existing_two_configure_gate.py
tools/ci/ram_existing_two_configure_receipt.py
tools/ci/ram_fixed3_hosted_stock_inventory.py
tools/ci/ram_fixed7_configure/CMakeLists.txt
tools/ci/ram_fixed7_configure_actor.py
tools/ci/ram_fixed7_configured_analysis_actor.py
tools/ci/ram_fixed7_configured_analysis_gate.py
tools/ci/ram_fixed7_configured_analysis_plan.py
tools/ci/ram_fixed7_configured_analysis_runner.py
tools/ci/ram_fixed7_public_pulse.py
tools/ci/ram_fixed7_stock_transport.py
tools/ci/ram_fl11_file_acl_component.ps1
tools/ci/ram_fl11_file_acl_fixture.json
tools/ci/ram_fl11_file_acl_neutral.ps1
tools/ci/ram_fl11_pe_certificate_fixture.json
tools/ci/ram_fl11_pe_component.ps1
tools/ci/ram_fl11_pe_fixture.json
tools/ci/ram_fl11_pe_neutral.ps1
tools/ci/ram_fl11_pe_virtual_image_fixture.json
tools/ci/ram_native_link_wire_metadata.ps1
tools/ci/ram_owned_hybrid_cmake_alternative.py
tools/ci/ram_owned_hybrid_cmake_stock.py
tools/ci/ram_private_cpu_exe_engineering.ps1
tools/ci/ram_private_cpu_exe_pe_pure.ps1
tools/ci/ram_private_win32_pressure_header_metadata.ps1
tools/ci/ram_r7a_dxil_compile_only.ps1
tools/ci/ram_r7a_dxil_link_only.ps1
tools/ci/ram_r7a_dxil_loader_metadata.ps1
tools/ci/ram_r7a_dxil_loader_metadata_stock.ps1
tools/ci/ram_r7a_dxil_loader_metadata_tests.ps1
tools/ci/ram_r7a_inert_pe_candidate_graph.ps1
tools/ci/ram_r7a_inert_pe_candidate_tests.ps1
tools/ci/ram_r7a_inert_pe_candidate_wire.ps1
tools/ci/ram_r7a_inert_pe_partial_graph.ps1
tools/ci/ram_r7a_inert_pe_partial_pure_stock.ps1
tools/ci/ram_r7a_inert_pe_partial_tests.ps1
tools/ci/ram_r7a_inert_pe_pure_stock.ps1
tools/ci/ram_r7a_inert_pe_stock_graph_actor.ps1
tools/ci/ram_r7a_terminal_pure_stock.ps1
tools/ci/ram_r7a_terminal_schema.ps1
tools/ci/ram_r7a_terminal_schema_tests.ps1
tools/ci/ram_r7c_native_compile_only.ps1
tools/ci/ram_r7c_native_fxc_import_metadata.ps1
tools/ci/ram_r7c_native_fxc_metadata.ps1
tools/ci/ram_r7c_native_link_metadata.ps1
tools/ci/ram_r7c_native_signature_dependency_metadata.ps1
tools/ci/ram_r7c_native_signature_json_declarations.ps1
tools/ci/ram_r7c_native_stock_headers.ps1
tools/ci/ram_r7c_selected_target_declaration.ps1
tools/ci/ram_r7c_selected_target_declaration_metadata.ps1
tools/ci/ram_r7c_selected_target_declaration_neutral.ps1
tools/ci/ram_vclibs_deflate_reference.ps1
tools/ci/ram_vclibs_runtime_metadata.ps1
tools/ci/ram_vclibs_runtime_metadata_pure.ps1
tools/ci/ram_wintrust_fixed3_export_decl_helper.ps1
tools/ci/ram_wintrust_fixed3_export_decl_neutral.ps1
tools/ci/ram_wintrust_fixed3_export_decl_prereg.json
tools/ci/ram_wintrust_retained_subownership_borrowed_supplement.json
tools/ci/ram_wintrust_retained_subownership_component.ps1
tools/ci/ram_wintrust_retained_subownership_custody_supplement.json
tools/ci/ram_wintrust_retained_subownership_facts.json
tools/ci/ram_wintrust_retained_subownership_leaf_clarifier.json
tools/ci/ram_wintrust_retained_subownership_neutral.ps1
tools/ci/ram_wintrust_retained_subownership_prereg.json
tools/ci/ram_wintrust_retained_subownership_ticket_clarifier.json
tools/ci/test_clang_ram_automatic_child.py
tools/ci/test_clang_ram_automatic_host.py
tools/ci/test_clang_ram_automatic_route.py
tools/ci/test_clang_ram_automatic_scoped_sarif.py
tools/ci/test_clang_ram_direct_analyzer.py
tools/ci/test_clang_ram_direct_material.py
tools/ci/test_fixed7_configure_receipt.py
tools/ci/test_flitz_automatic_scoped_sarif.py
tools/ci/test_flitz_clean_shipping_closure.py
tools/ci/test_flitz_cmake_lint_route.py
tools/ci/test_flitz_code_alert_counts.py
tools/ci/test_flitz_code_alert_rule_counts.py
tools/ci/test_flitz_completed_producer_projection.py
tools/ci/test_flitz_configured_route_adapter.py
tools/ci/test_flitz_gitleaks_boundary.py
tools/ci/test_flitz_license_provenance.py
tools/ci/test_flitz_mandatory_development_tool_route.py
tools/ci/test_flitz_native_coverage_hosted.py
tools/ci/test_flitz_nested_source_consistency.py
tools/ci/test_flitz_nested_source_registry.py
tools/ci/test_flitz_private_store_evidence.py
tools/ci/test_flitz_producer_custody.py
tools/ci/test_flitz_ram_completed_producer_bridge.py
tools/ci/test_flitz_retail_artifact_evidence.py
tools/ci/test_flitz_retail_source_map.py
tools/ci/test_flitz_ruff_route.py
tools/ci/test_flitz_security_coverage.py
tools/ci/test_flitz_security_current_held.py
tools/ci/test_flitz_security_current_receipt.py
tools/ci/test_flitz_security_event_route.py
tools/ci/test_flitz_security_route.py
tools/ci/test_flitz_source_policy_v2.py
tools/ci/test_flitz_store_audit_policy.py
tools/ci/test_flitz_store_audit_security.py
tools/ci/test_flitz_store_local_msix_profile.py
tools/ci/test_flitz_store_preflight.py
tools/ci/test_flitz_store_preflight_hosted.py
tools/ci/test_flitz_store_preflight_native_route.py
tools/ci/test_flitz_store_ui_selector.py
tools/ci/test_flitz_store_wack_preflight.py
tools/ci/test_flitz_unreaped_direct_child.py
tools/ci/test_flitz_zizmor_scope.py
tools/ci/test_ram_existing_two_configure_gate.py
tools/ci/test_ram_existing_two_configure_receipt.py
tools/ci/test_ram_fixed3_hosted_stock_inventory.py
tools/ci/test_ram_fixed7_configured_analysis_gate.py
tools/ci/test_ram_fixed7_configured_analysis_plan.py
tools/ci/test_ram_fixed7_public_pulse.py
tools/ci/test_tile_dxc_public_pulse.py
tools/ci/tile_dxc_public_pulse.py
tools/export_source_evidence.py
tools/native_qualification/compile_gpu_compact_d3d12.ps1
tools/native_qualification/observe_gpu_warp_stock_roles.ps1
tools/native_qualification/run_adaptive_arena_self_residency.ps1
tools/native_qualification/run_adaptive_ingest_native_cng.ps1
tools/native_qualification/run_cng_aead_known_answer.ps1
tools/native_qualification/run_gpu_compact_warp.ps1
tools/native_qualification/run_gpu_compact_warp_dxc_cohort.ps1
tools/native_qualification/run_gpu_compact_warp_ladder.ps1
tools/native_qualification/run_tile_rank_dxc_compile_listing.ps1
tools/native_qualification/warp_stock_role_pins.json
tools/release_osv_inputs.py
tools/test_export_source_evidence.py
""".splitlines()
P0_ROUTE_ADDED = (
    ".github/workflows/ram-msvc-stock-p0.yml",
    "tools/ci/ram_msvc_p0_extd_page.ps1",
    "tools/ci/ram_msvc_p0_extd_pages_frozen.json",
    "tools/ci/ram_msvc_p0_frozen_verifier.ps1",
    "tools/ci/ram_msvc_p0_mixed_controls_frozen.json",
    "tools/ci/ram_msvc_p0_native_abi.ps1",
    "tools/ci/ram_msvc_p0_native_actor.ps1",
    "tools/ci/ram_msvc_p0_native_owner.ps1",
    "tools/ci/ram_msvc_p0_owner_clarifier_frozen.json",
    "tools/ci/ram_msvc_p0_pending_controls_frozen.json",
    "tools/ci/ram_msvc_p0_phase_decision.ps1",
    "tools/ci/ram_msvc_p0_phase_inputs_frozen.json",
    "tools/ci/ram_msvc_p0_row_projection_frozen.json",
    "tools/ci/ram_msvc_p0_stock_plan_frozen.json",
)
P0_ROUTE_MODIFIED = (
    ".gitattributes",
    ".github/workflows/clang-ram-automatic-scoped.yml",
    ".github/workflows/clang-ram-direct-command.yml",
    ".github/workflows/flitz-store-preflight.yml",
    "LICENSING.md",
    "tools/ci/clang_known_calibration.py",
    "tools/ci/clang_ram_automatic_route_policy.json",
    "tools/ci/clang_ram_direct_analyzer.py",
    "tools/ci/flitz_store_preflight_hosted.py",
    "tools/ci/test_clang_ram_automatic_route.py",
)
P0_ROUTE_CASES = (
    (
        "P0_OTHER_EXACT",
        "PASS",
        "945a466b2145f1f648f19e36848aa8265c291b59e6f655016012836d7e381de6",
        "25f31b7002a6e4638669479bc9e5b301491d6451332e865e9bd9c81f3a6e54d6",
        776,
        708,
        {
            "changed_raw": (
                970,
                "19c8f3a6a8171d06e990be2310124ef4e0f0a85ac11cdcb4d62d8fa33e1423cd",
                "3c8f7dcc1176932c7acea986e3f97a956c880e25",
                "54ab811ec0d2725abb85339a1d497f308c94f66336f34a2d1160d054da310c8a",
            ),
            "current_commit": (
                257,
                "78869f417a1134a3fdae72d90d0d591c17191750de3dd746ab3ac6b46840c584",
                "65e7eb8ded3ac0e58abad1ff57bcf66edbbc7f34",
                "c199114b1fe530c71c555ee1fd288aeb88dada4ad7baee8a1d9ad1ed7943f3a7",
            ),
            "current_tree_raw": (
                100061,
                "2344229ee0560447f0b46eb2fc7a13f3327c92b93172352f2f91bb786de6aebc",
                "ab704caafe7cf39e0e3901673346e0f2af50a4f7",
                "a5df2b82e0d596587d006c6d6510379101f78f6417e84c7d81f04869231ba622",
            ),
            "material_raw": (
                21186,
                "a55f8f6adf2155bfe966cf92174148b34b69753d3c460b0ace3ee8dc95e49ab6",
                "0a6dade7ca04dcb5264c6aec8be2b0faf9c32a96",
                "939cf6ccb49fc6e3bdf04bcb1b85fd577592a7c5c94036a3556b5277791695a3",
            ),
            "previous_commit": (
                184,
                "43d773b567fac5434dcca6d69cb74eb08ed3c97f59525c9d1c83ba6212578829",
                "2584a5696aacd11fda65cca272e9dcfd80e288d2",
                "82d5ed9e3a80a8d8d249d305ba2cdf6cf4bb7cd407008e4d76274a20bc370ab7",
            ),
            "previous_tree_raw": (
                98386,
                "66335603a5816d6905bc6cc5c61dc638e53e362e99f856c0860c894541d267db",
                "70db7bc99524aa5d7dd74d2c6a4bffcf47336aa1",
                "6a2fab7edfd1957b5e749461b3c4f435e992c8ee79f2abe5be3a4e08e081df27",
            ),
            "route_raw": (
                2782,
                "e95b6fcd789a165f0029d88d7d7e2706b69bb2b5d5fad8508e017061c5b04030",
                "ceee46f1fcbe0f3309145ad5003882b7c0b3c9ff",
                "a468e8dba47e733b6554df525489e4b37fa8f095a8057769288acda262746149",
            ),
        },
        (
            2671,
            "5478ed60942d2b1aa502a67b06f3b7bd9c45036401c707b19fc3f4cca18d68d2",
            "8a7ed32228a295428e4f055baac1441227246580",
            "4fc960192fae4231ac22f8ab7e80dc1f14c8b8c9d1171bf0b1e6e649870e0991",
        ),
    ),
    (
        "P0_EXTRA_OTHER",
        "CURRENT_SHAPE",
        "69663d0f0bc9054ee8713f2c0b69c269440f43cdb6d2111394f5b8cde1501fa5",
        "11c89dd905d358a0b9f3cb613c31326b0bef7195490b215139d7cdacae6288dd",
        777,
        709,
        {
            "changed_raw": (
                1013,
                "0c89f5c7bccf269b20057c5fbdf752ba8d1bb6da04dfa316bcbe3aaca72b3def",
                "de484090dbd519620d9086aa6e26dbbfc2f4dfad",
                "f2bca419f03c969082e2d2007168df1fde4f1d717065284ba10f346e9883bcb2",
            ),
            "current_commit": (
                257,
                "9e8a95a9f0f52b069c27c69af24164c9f4b82b5fbc2c3807058ba764a46c5299",
                "299f86fe0c138679dd0ea840ff4106b9932851c5",
                "98cef83a2d4fb5916f284032c4e295a4c64ed74fd1e7d2580ab9d141b60b9be5",
            ),
            "current_tree_raw": (
                100181,
                "fdeb8dce87ba6cf1e4fc5cf2ace4e9d1f317df0f264b56072118e2be11c5ba77",
                "f37ef67cf4ab0a2ad2cecf956932766da37b0a7e",
                "7c2fd4b4f15441bf6252a649ac567d743c3d20123a094d8eb678e5dc64b5c05f",
            ),
            "material_raw": (
                21186,
                "a55f8f6adf2155bfe966cf92174148b34b69753d3c460b0ace3ee8dc95e49ab6",
                "0a6dade7ca04dcb5264c6aec8be2b0faf9c32a96",
                "939cf6ccb49fc6e3bdf04bcb1b85fd577592a7c5c94036a3556b5277791695a3",
            ),
            "previous_commit": (
                184,
                "43d773b567fac5434dcca6d69cb74eb08ed3c97f59525c9d1c83ba6212578829",
                "2584a5696aacd11fda65cca272e9dcfd80e288d2",
                "82d5ed9e3a80a8d8d249d305ba2cdf6cf4bb7cd407008e4d76274a20bc370ab7",
            ),
            "previous_tree_raw": (
                98386,
                "66335603a5816d6905bc6cc5c61dc638e53e362e99f856c0860c894541d267db",
                "70db7bc99524aa5d7dd74d2c6a4bffcf47336aa1",
                "6a2fab7edfd1957b5e749461b3c4f435e992c8ee79f2abe5be3a4e08e081df27",
            ),
            "route_raw": (
                2782,
                "e95b6fcd789a165f0029d88d7d7e2706b69bb2b5d5fad8508e017061c5b04030",
                "ceee46f1fcbe0f3309145ad5003882b7c0b3c9ff",
                "a468e8dba47e733b6554df525489e4b37fa8f095a8057769288acda262746149",
            ),
        },
        None,
    ),
    (
        "P0_MISSING_TRANSITION",
        "SHAPE_TRANSITION",
        "ceb6ac04c7f18b7a24539f09502da007a2ee32772f4671121ad3191eaa2a795b",
        "bdf82ea05a671c907003142370cf8932ab2b45e560c3c580eb477bca95e8153a",
        776,
        708,
        {
            "changed_raw": (
                970,
                "19c8f3a6a8171d06e990be2310124ef4e0f0a85ac11cdcb4d62d8fa33e1423cd",
                "3c8f7dcc1176932c7acea986e3f97a956c880e25",
                "54ab811ec0d2725abb85339a1d497f308c94f66336f34a2d1160d054da310c8a",
            ),
            "current_commit": (
                257,
                "42bd1f8182a165872d18b5be8d8aa146843bf7715a0b303a67ee663a7a4e9ed0",
                "16adc522eed015b025f563df5dbf173d762b6ab2",
                "4610fddf71f0f2bd02a9d6a967af1cb23776d7a97dea8380e5245d857621ee31",
            ),
            "current_tree_raw": (
                100061,
                "b5a1f17bc0c20d130ce39c9b3cb08095be07ae114153fea9bb32413dd07baa57",
                "30ce1c90d9ee7b52df52c6f1d67b57a3eb037de6",
                "012215249ed4a6230b4592ef9a512e7e86ba5bd8601b6d2d5053798bac96301b",
            ),
            "material_raw": (
                21186,
                "a55f8f6adf2155bfe966cf92174148b34b69753d3c460b0ace3ee8dc95e49ab6",
                "0a6dade7ca04dcb5264c6aec8be2b0faf9c32a96",
                "939cf6ccb49fc6e3bdf04bcb1b85fd577592a7c5c94036a3556b5277791695a3",
            ),
            "previous_commit": (
                184,
                "43d773b567fac5434dcca6d69cb74eb08ed3c97f59525c9d1c83ba6212578829",
                "2584a5696aacd11fda65cca272e9dcfd80e288d2",
                "82d5ed9e3a80a8d8d249d305ba2cdf6cf4bb7cd407008e4d76274a20bc370ab7",
            ),
            "previous_tree_raw": (
                98386,
                "66335603a5816d6905bc6cc5c61dc638e53e362e99f856c0860c894541d267db",
                "70db7bc99524aa5d7dd74d2c6a4bffcf47336aa1",
                "6a2fab7edfd1957b5e749461b3c4f435e992c8ee79f2abe5be3a4e08e081df27",
            ),
            "route_raw": (
                2736,
                "192f74ab5db79860bdd4da545c9ddaaed84c3268053868b7864f9e5986979cb7",
                "5c5bfcf10ada0ed4090b8e418a663ea4c5c6d49a",
                "5016f058a0114e803a0da2ef3929a4f4e2036d075071caeef74495f2ecb96e1e",
            ),
        },
        None,
    ),
    (
        "P0_MISSING_DIFF",
        "DIFF_EXACT",
        "945a466b2145f1f648f19e36848aa8265c291b59e6f655016012836d7e381de6",
        "25f31b7002a6e4638669479bc9e5b301491d6451332e865e9bd9c81f3a6e54d6",
        776,
        708,
        {
            "changed_raw": (
                930,
                "32de1c596bf7c2cee476dcb0ecedad6ee668a8281f5d2cb69793582311ff9ba8",
                "c94cdeaee3c050df7dea9e34c568bf83a4fad6a1",
                "d35b4cd9f6505c2111507cfdc7f161e13f050ede86d61c8226dc3e1d0ecc8edc",
            ),
            "current_commit": (
                257,
                "78869f417a1134a3fdae72d90d0d591c17191750de3dd746ab3ac6b46840c584",
                "65e7eb8ded3ac0e58abad1ff57bcf66edbbc7f34",
                "c199114b1fe530c71c555ee1fd288aeb88dada4ad7baee8a1d9ad1ed7943f3a7",
            ),
            "current_tree_raw": (
                100061,
                "2344229ee0560447f0b46eb2fc7a13f3327c92b93172352f2f91bb786de6aebc",
                "ab704caafe7cf39e0e3901673346e0f2af50a4f7",
                "a5df2b82e0d596587d006c6d6510379101f78f6417e84c7d81f04869231ba622",
            ),
            "material_raw": (
                21186,
                "a55f8f6adf2155bfe966cf92174148b34b69753d3c460b0ace3ee8dc95e49ab6",
                "0a6dade7ca04dcb5264c6aec8be2b0faf9c32a96",
                "939cf6ccb49fc6e3bdf04bcb1b85fd577592a7c5c94036a3556b5277791695a3",
            ),
            "previous_commit": (
                184,
                "43d773b567fac5434dcca6d69cb74eb08ed3c97f59525c9d1c83ba6212578829",
                "2584a5696aacd11fda65cca272e9dcfd80e288d2",
                "82d5ed9e3a80a8d8d249d305ba2cdf6cf4bb7cd407008e4d76274a20bc370ab7",
            ),
            "previous_tree_raw": (
                98386,
                "66335603a5816d6905bc6cc5c61dc638e53e362e99f856c0860c894541d267db",
                "70db7bc99524aa5d7dd74d2c6a4bffcf47336aa1",
                "6a2fab7edfd1957b5e749461b3c4f435e992c8ee79f2abe5be3a4e08e081df27",
            ),
            "route_raw": (
                2782,
                "e95b6fcd789a165f0029d88d7d7e2706b69bb2b5d5fad8508e017061c5b04030",
                "ceee46f1fcbe0f3309145ad5003882b7c0b3c9ff",
                "a468e8dba47e733b6554df525489e4b37fa8f095a8057769288acda262746149",
            ),
        },
        None,
    ),
)
P0_ROUTE_BEFORE_ROOT = "c7148ac955d44c4bb5130fd7e996a464401015edeca0b562ce1befe61e570ab3"
P0_ROUTE_BEFORE_HEAD = "ddd565af460cfdb045b4f7eddf9fb593b5573d37785ff6d6973f915ae2358453"


# Distinct current Merkle OTHER-only route; all historical P0 fixtures retained.
MERKLE_ROUTE_BEFORE_PATHS = tuple(sorted(tuple(P0_ROUTE_BEFORE_PATHS) + P0_ROUTE_ADDED))
MERKLE_ROUTE_ADDED = (
    ".github/workflows/ram-msvc-p0-merkle-authority-neutral.yml",
    "tools/ci/ram_msvc_p0_merkle_authority.ps1",
    "tools/ci/ram_msvc_p0_merkle_authority.py",
    "tools/ci/ram_msvc_p0_merkle_frozen.json",
    "tools/ci/ram_msvc_p0_merkle_frozen_test.ps1",
    "tools/ci/test_ram_msvc_p0_merkle_authority.py",
)
MERKLE_ROUTE_BEFORE_HEAD = "ae10fbd44c571e88e9bd8a2bdebb742b8845448a4ed6b69d31a48dfb6f959cde"
MERKLE_ROUTE_BEFORE_ROOT = "0caaa5f8b4b7cf4dbd0be058df086cfaae6a8cca52c9df2fc81a34c9a83ea4f1"
MERKLE_ROUTE_KEYS = (
    "changed_raw",
    "current_commit",
    "current_tree_raw",
    "material_raw",
    "previous_commit",
    "previous_tree_raw",
    "route_raw",
)
# Independent complete four-pins; share only exact identical prior/raw values.
MERKLE_ROUTE_PINS = (
    (
        645,
        "e4d0be1bffeed2daa9cde3e70f79152ea9c05043fa1ed95988a74a38ee399b74",
        "733c578a4172d2503f82b757c60bf884bddaf931",
        "b5f07a780c3bcbfacfb971755726a7dd7551cbb05b32b9bc35fa5a6019c2e073",
    ),
    (
        261,
        "af4f75c1056f770e18cdad7330377812c2aca4a4ea29f510151b7df72f0057ad",
        "a338cab527dc0fa518c09ca8da014da7441f9b96",
        "43198cad6c82deaf6b9313112674027d95fe0a8b15034a406547dd120d880b63",
    ),
    (
        100795,
        "9989c51b799ee919d1af5d7c01ec31517aaa614bd1dad21533006bbfc2c85414",
        "dac7bc7823cab0ab5f20934c19adc51c57641c3b",
        "5d2d8a0afa04c04fb6e9ecf357fef2124beb11e39f4dd3cb036dfca0c1945102",
    ),
    (
        21190,
        "3eb0974251d80f4d40b409a553995ad6825d5211fcc397384846712b9a0cb5a6",
        "45b400926011f7657c73dd5ed9bec6b5dc696f5d",
        "642e49bb6b37c942b3915bfbebdbb73ab3209985434445aa616103b625dc878f",
    ),
    (
        188,
        "26acec9d69d7b90b73d0929f5b75d7670381c474e438ca99052e3e1f4f83192a",
        "d15f51c97ebe27898fa871f61e0fda29db9df99a",
        "e0f6f3bcf0acb325f7b12e012a29a89445c1034ea2520ee4f3de0d5fe5c40154",
    ),
    (
        100061,
        "8a6be3a8bc65ff4d44dc0e261a81524da36ecd4be2232a0dc3b3702df6e21fe7",
        "36917ed0824a2e582206c62d759b81e78571ca17",
        "3fce8627d872ee037a0272adc9012df3c3e4a0e4f62e93b1bf3bb2ba66c52e8d",
    ),
    (
        2441,
        "d2dd1b3cccbed85a39b87b2d03044e724bb309468808ee6cc9c0fbf424886df3",
        "84401a7bda12edd1bbd26bdd2ca8296a7f4869a9",
        "3bc413e0ad905d66398cf2cf875c1ab91614753baea43f2ff03f2cf29887d706",
    ),
    (
        2138,
        "b3dd55fbfb96ec13369b5cf8fd49f9a27b5ca46b1b8bb2217c2a88066d829ab0",
        "18db2a7613bbdb6c92c5ff8141fdf8d0cfae6e6e",
        "20c70b202f91ef2c5f36bfecdad299e48d0dd5df4b2d793a2cdab0747cb476bb",
    ),
    (
        692,
        "690744868a300e4a0ce3fe4aedc95d85b943b99bff3e25edc92d38c8e4e7d644",
        "3e09778fdc9f8f5e66fad0fbbb620da251f1357d",
        "c8ddcfbb950ed184ab055fd3f16d295a29bc24cd353e8fbdd9260968b34a6867",
    ),
    (
        261,
        "7ca2469284893249bc5a395cfc4c753a270aafe2c99bf61d0c9f35cfd2544f3e",
        "a23bcafe0744337ea572f65c84b27f697ad1e1d7",
        "d179f7d7d76d100b31ae3dbf9616477e562e03c89872bc3e94f03f5f653e86b2",
    ),
    (
        100919,
        "6c3a352f3f4d3523fab68436fac23f1fedd8e29dd775f78b9787b08ebbb6691d",
        "c8ef2ca03f1d10624cf65eed2c332df64426e7b1",
        "0b9cf46af039bd703a7cb0562b7fa30f6add0701eb7c8bb960bfa2ace9c0c9a6",
    ),
    (
        261,
        "7f304c3171fb3988dcf3da9afbbb1e4a6af051fbf95c1d194a14bf0b4d0e8667",
        "b38f30acded48e88d17106b51f2fe197a47f73c4",
        "62246f519f38a95e5bc05c04edd88cdb4840fceb95625e4bde0f5afc3df099bd",
    ),
    (
        100795,
        "da79c5aa39452e267a9eb603ed4aa5943fca62633653a2bee70978fcc9bd0be5",
        "02e9a5a5805c22179aba5ebd0f33850337d268d6",
        "8753e49a78d4bdfa868f107a285b35b1b9461743811a7818d6fc5d2225fd15a3",
    ),
    (
        2393,
        "a741fe0b5f6af21d8f058ae8f23dde1bbddf71dfa7d3ce22e4db34cb20d8f65f",
        "ce7b9fe055c2d25f7f0c1f8163c41002e7b550bc",
        "404025dfaac5c77e0a5b8ec3cc5acc24a3ff81057805a22678d1221c546151d9",
    ),
    (
        586,
        "0001faf73ae2cc8460565ac37be1c279dc814bac06281b1335aacb9c1cf8ebcd",
        "63df557cc59b138fcd0087155c2c982e9d56f2fc",
        "89b98b20d67737a1cbcb560caee53dbdb4dd6fbdb3156a961c1158cfe23abdb7",
    ),
)
MERKLE_ROUTE_CASES = (
    (
        "MERKLE_OTHER_EXACT",
        "PASS",
        "529f4a646c20d7fe8dc7fc7c3a72b34de8ff48303c537a2383c62565a8cb90bf",
        "31904ce8d0f1e36d8c1ce76c421173f2fcabc6c97bb4e1fe5d18f8d300f7b0c7",
        782,
        714,
        (0, 1, 2, 3, 4, 5, 6),
        7,
    ),
    (
        "MERKLE_EXTRA_OTHER",
        "CURRENT_SHAPE",
        "aada6c9e789d7c3133cc12a5f56f9f0c3d6d01d68a281c35607e43d2b355887e",
        "c696d661d37a5d8e85244a866e8e0c3f7c97f8b23170720b2f511b70cfc97e0e",
        783,
        715,
        (8, 9, 10, 3, 4, 5, 6),
        None,
    ),
    (
        "MERKLE_MISSING_TRANSITION",
        "SHAPE_TRANSITION",
        "8d522bdc689efc73ecb593a3272575e47f0aef30606b1a4d9561d7bd1664754f",
        "bfb608fcf9b2d540a18bdb55c4c9dd8cb69e2457892f829391c103c2f4d36059",
        782,
        714,
        (0, 11, 12, 3, 4, 5, 13),
        None,
    ),
    (
        "MERKLE_MISSING_DIFF",
        "DIFF_EXACT",
        "529f4a646c20d7fe8dc7fc7c3a72b34de8ff48303c537a2383c62565a8cb90bf",
        "31904ce8d0f1e36d8c1ce76c421173f2fcabc6c97bb4e1fe5d18f8d300f7b0c7",
        782,
        714,
        (14, 1, 2, 3, 4, 5, 6),
        None,
    ),
)


def _other_route_fixture(case, names, added, label, marker, extra_path):
    prefix = label.upper()
    conventional_suffixes = {
        "c",
        "cc",
        "cpp",
        "cxx",
        "c++",
        "h",
        "hh",
        "hpp",
        "hxx",
        "h++",
        "ipp",
        "inl",
        "inc",
        "ixx",
        "hlsl",
        "hlsli",
    }
    conventional = sorted(
        name for name in names if "." in name and name.rsplit(".", 1)[-1].lower() in conventional_suffixes
    )
    previous = {name: ("prior " + label + " route witness " + name + "\n").encode() for name in names}
    material_raw = canonical({"scope": prefix + "_OTHER_ONLY", "conventional": conventional, "version": 1})
    previous[route.MATERIAL] = material_raw
    previous[route.POLICY] = canonical(policy_for(previous))
    before_tree, before_rows = invented_tree(previous)
    previous_commit = commit(before_tree, marker=marker + "-before")
    before = blob(b"commit", previous_commit)
    current = dict(previous)
    for name in P0_ROUTE_MODIFIED + added:
        current[name] = ("current " + label + " route witness " + name + "\n").encode()
    current[route.POLICY] = canonical(policy_for(current, previous))
    if case == prefix + "_EXTRA_OTHER":
        current[extra_path] = b"invented extra OTHER\n"
    if case == prefix + "_MISSING_TRANSITION":
        bad = json.loads(current[route.POLICY])
        bad["transition"]["added"] = bad["transition"]["added"][:-1]
        current[route.POLICY] = canonical(bad)
    current_tree, current_rows = invented_tree(current)
    current_commit = commit(current_tree, [before], marker=marker + "-current")
    head = blob(b"commit", current_commit)
    changed = sorted(name for name in set(previous) | set(current) if previous.get(name) != current.get(name))
    if case == prefix + "_MISSING_DIFF":
        changed.remove(added[0])
    changed_raw = ("\0".join(changed) + "\0").encode()
    return {
        "head": head,
        "before": before,
        "current_commit": current_commit,
        "previous_commit": previous_commit,
        "current_tree_raw": current_rows,
        "previous_tree_raw": before_rows,
        "changed_raw": changed_raw,
        "route_raw": current[route.POLICY],
        "material_raw": material_raw,
        "conventional": conventional,
        "material": material,
    }


def p0_route_fixture(case):
    return _other_route_fixture(
        case, P0_ROUTE_BEFORE_PATHS, P0_ROUTE_ADDED, "P0", "p0", "tools/ci/ram_msvc_p0_extra_unenrolled.json"
    )


def merkle_route_fixture(case):
    return _other_route_fixture(
        case,
        MERKLE_ROUTE_BEFORE_PATHS,
        MERKLE_ROUTE_ADDED,
        "Merkle",
        "merkle",
        "tools/ci/ram_msvc_merkle_extra_unenrolled.json",
    )


# Current mixed128 source-enrollment shape, separately frozen invented full native trees.
MIXED128_ROUTE_ADDED = tuple(
    json.loads(r"""[
  "research/private_app_cpu/owned_buffer_standalone/mixed128_historical_CMakeLists.txt",
  "research/private_app_cpu/owned_buffer_standalone/mixed128_historical_README.txt",
  "research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py",
  "research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp"
]""")
)
MIXED128_ROUTE_MODIFIED = tuple(
    json.loads(r"""[
  ".gitattributes",
  ".github/workflows/clang-ram-automatic-scoped.yml",
  ".github/workflows/clang-ram-direct-command.yml",
  "LICENSING.md",
  "research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt",
  "research/private_app_cpu/owned_buffer_standalone/README.md",
  "tools/ci/clang_known_calibration.py",
  "tools/ci/clang_ram_automatic_route_policy.json",
  "tools/ci/clang_ram_direct_analyzer.py",
  "tools/ci/clang_ram_direct_enrollment.json",
  "tools/ci/clang_ram_direct_material.py",
  "tools/ci/test_clang_ram_automatic_host.py",
  "tools/ci/test_clang_ram_automatic_route.py",
  "tools/ci/test_clang_ram_direct_analyzer.py",
  "tools/ci/test_clang_ram_direct_material.py"
]""")
)
MIXED128_ROUTE_CASES = json.loads(r"""[
  {
    "case": "PASS",
    "verdict": "PASS",
    "before": "db8f1d2ba6bc5e375bd404130d4cb371c957efd74f5ead0349ea469683b117de",
    "head": "efa5f706e3e6b0aa92b07006fbc2da9508892dc1d24f1f3f3332006c605ac2e8",
    "beforeTree": "407014d84f3a70b50454168dd6f718bc07fd9de59ca8e9e971addd184bf8655f",
    "tree": "1b6069ec7a2677562ebb82cf91e474d52efd5e3fb60f50d2e009b5b794f9f78b",
    "priorRows": 782,
    "rows": 786,
    "priorLeaves": 714,
    "leaves": 718,
    "conventional": 332,
    "raw": [
      [
        263,
        "7f002ad672379c74bd5f059206e15fbdda9090e1651a7c3ce7de5da4ee2e6d57",
        "b7e8ed055b0b69f5699ea17c7281f62a3d066530",
        "d7b59c1ba01ab9151ea5ee3640ef4e40041e545db707b999bce02c4c95ccc894"
      ],
      [
        190,
        "d31588cc1a6c52bc299734ca7da5020ea371d0c10e17f0d931e2610b925a6d48",
        "1dd34183748b36a8eb5e093cfdbea44159686e7e",
        "ad9d7a32d6f66320dda6bfc591d74746382336c130bcc327984bda08b722a4ef"
      ],
      [
        101426,
        "f08e98e95883cf063bcd7cbe64fb46f98708292bc48dcb7cff16695f42ac57b1",
        "f1cef7f25821ef0814c83ae9bbbe0b17f49c243d",
        "6140f7ddac8e08d50d9e45fbaad55c7b3d6db4cc2c6f360a8ce1a6d3c737cb86"
      ],
      [
        100795,
        "2fbb665f2d8b644ae1b303832552884b6010b03879e573f6fb45fc79f3df89dd",
        "f86b89ef974daa013628aa409745571cb0c36bd6",
        "36e52896843060766fe1813b9f56a5845ab1cf0b6d3b46faee3a98514220d0c2"
      ],
      [
        2488,
        "3897e6dc17b2c4d32ad2b25ffec6aad67245fdd7c52a8e404de016f2e7df13f6",
        "a88ec41751441e187269e965f93e94cb708b7291",
        "7d9a54f026919919e630c1eac4dc7f1c25c2896d76c5290b8cda90c1623b57a7"
      ],
      [
        21295,
        "742e52568f7b080024260bc45aec927de6a983c6bd902b74d02268659251a518",
        "e67c5675d4a1f68457d66458468c83c655a73363",
        "c77d7bc067987e9743a35ad432c7839fd67ad6ae2c6eab857b2b7e6ebbb089b0"
      ],
      [
        942,
        "0d32b6ab4b9d4605134f2de821acf90841ddebac0b02dc63e2102a89090c35db",
        "7a65db3851bf6f008ad8941fa12fa85141718e65",
        "ce9d7be75c9c765c1fe1ce5882989bfd480094b737614efd4b528ec9625b386d"
      ]
    ],
    "receipt": [
      2468,
      "ac9a7189409a1798ecfed1530458f3261f3df3249af034500fa1ffdcd5a5ce43",
      "3189d66da1b7d5d74ade5988ca9f4a398767712e",
      "5ab7adba68f95557563ca887b9ba3fb967d7c05e425c5272439dea3c68b0068a"
    ],
    "typed": [
      [
        ".gitattributes",
        "GATE_INPUT"
      ],
      [
        ".github/workflows/clang-ram-automatic-scoped.yml",
        "GATE_INPUT"
      ],
      [
        ".github/workflows/clang-ram-direct-command.yml",
        "GATE_INPUT"
      ],
      [
        "LICENSING.md",
        "GATE_INPUT"
      ],
      [
        "research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt",
        "OUTSIDE_SELECTED_SCOPE"
      ],
      [
        "research/private_app_cpu/owned_buffer_standalone/README.md",
        "OUTSIDE_SELECTED_SCOPE"
      ],
      [
        "research/private_app_cpu/owned_buffer_standalone/mixed128_historical_CMakeLists.txt",
        "ENROLLED_TRANSITION"
      ],
      [
        "research/private_app_cpu/owned_buffer_standalone/mixed128_historical_README.txt",
        "ENROLLED_TRANSITION"
      ],
      [
        "research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py",
        "ENROLLED_TRANSITION"
      ],
      [
        "research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp",
        "ENROLLED_TRANSITION"
      ],
      [
        "tools/ci/clang_known_calibration.py",
        "GATE_INPUT"
      ],
      [
        "tools/ci/clang_ram_automatic_route_policy.json",
        "GATE_INPUT"
      ],
      [
        "tools/ci/clang_ram_direct_analyzer.py",
        "GATE_INPUT"
      ],
      [
        "tools/ci/clang_ram_direct_enrollment.json",
        "GATE_INPUT"
      ],
      [
        "tools/ci/clang_ram_direct_material.py",
        "GATE_INPUT"
      ],
      [
        "tools/ci/test_clang_ram_automatic_host.py",
        "GATE_INPUT"
      ],
      [
        "tools/ci/test_clang_ram_automatic_route.py",
        "GATE_INPUT"
      ],
      [
        "tools/ci/test_clang_ram_direct_analyzer.py",
        "GATE_INPUT"
      ],
      [
        "tools/ci/test_clang_ram_direct_material.py",
        "GATE_INPUT"
      ]
    ]
  },
  {
    "case": "EXTRA_OTHER",
    "verdict": "CURRENT_SHAPE",
    "before": "db8f1d2ba6bc5e375bd404130d4cb371c957efd74f5ead0349ea469683b117de",
    "head": "9a8f5c7a9bae3a1136fbae4c71fa83685103427f3f6f20e0806e9c8964b70793",
    "beforeTree": "407014d84f3a70b50454168dd6f718bc07fd9de59ca8e9e971addd184bf8655f",
    "tree": "aaac215ae980dce5829b02da0073aa86ad5c2d4e8e64ac275ecae0f37635593f",
    "priorRows": 782,
    "rows": 787,
    "priorLeaves": 714,
    "leaves": 719,
    "conventional": 332,
    "raw": [
      [
        263,
        "2ef0a2166b052dda75dfe3aa7a9d1e45037ebeb334b576b93c47e978100fe6ea",
        "5b930da4547af1f0f940b5c4eaf79b57cdf2d048",
        "f9472ea205a716fba58a7b414bf61fce02d7430127ced737b40202c258e1a44d"
      ],
      [
        190,
        "d31588cc1a6c52bc299734ca7da5020ea371d0c10e17f0d931e2610b925a6d48",
        "1dd34183748b36a8eb5e093cfdbea44159686e7e",
        "ad9d7a32d6f66320dda6bfc591d74746382336c130bcc327984bda08b722a4ef"
      ],
      [
        101582,
        "9eecc04a279eb22f197722fbe48b494961df6db3669d0f563bee002ae5ffe3d2",
        "ffd47c305e51156a3b579be408720d2292166c85",
        "9ca376a9045f4c8252246e0aee8e03faa3e390743c506cf83e1ac1604ed17c2f"
      ],
      [
        100795,
        "2fbb665f2d8b644ae1b303832552884b6010b03879e573f6fb45fc79f3df89dd",
        "f86b89ef974daa013628aa409745571cb0c36bd6",
        "36e52896843060766fe1813b9f56a5845ab1cf0b6d3b46faee3a98514220d0c2"
      ],
      [
        2488,
        "3897e6dc17b2c4d32ad2b25ffec6aad67245fdd7c52a8e404de016f2e7df13f6",
        "a88ec41751441e187269e965f93e94cb708b7291",
        "7d9a54f026919919e630c1eac4dc7f1c25c2896d76c5290b8cda90c1623b57a7"
      ],
      [
        21295,
        "742e52568f7b080024260bc45aec927de6a983c6bd902b74d02268659251a518",
        "e67c5675d4a1f68457d66458468c83c655a73363",
        "c77d7bc067987e9743a35ad432c7839fd67ad6ae2c6eab857b2b7e6ebbb089b0"
      ],
      [
        1021,
        "abb532778d99b8eb54b1782fd354b72d053504722e896c7b18b43ce93c7173c2",
        "c6aea86b341e035fdbc238380f091f84060b88b9",
        "6407d2e65ec8817cce4a52ad85d931f677dcdff33036acd89106e34f018f62e8"
      ]
    ]
  },
  {
    "case": "MISSING_TRANSITION",
    "verdict": "SHAPE_TRANSITION",
    "before": "db8f1d2ba6bc5e375bd404130d4cb371c957efd74f5ead0349ea469683b117de",
    "head": "bc9ecc0a6840020d9ea9b1b828ecb3453d320b8431bf6b00502dba16c903554c",
    "beforeTree": "407014d84f3a70b50454168dd6f718bc07fd9de59ca8e9e971addd184bf8655f",
    "tree": "11129c795061b7dc0fddf30f83196403cc328d950ca69ef2fb2f90da5f1dd6ef",
    "priorRows": 782,
    "rows": 786,
    "priorLeaves": 714,
    "leaves": 718,
    "conventional": 332,
    "raw": [
      [
        263,
        "df5cfe8b9a16d651c1e0966f27ff16c47a228dea3dc313be150d54b20c036406",
        "c50cf97ea2db26be2a3d04195248b7a56034091d",
        "5cabc624211eb718ba52ceae0a288e609b525f53d1bc18f258086c6eb5be316b"
      ],
      [
        190,
        "d31588cc1a6c52bc299734ca7da5020ea371d0c10e17f0d931e2610b925a6d48",
        "1dd34183748b36a8eb5e093cfdbea44159686e7e",
        "ad9d7a32d6f66320dda6bfc591d74746382336c130bcc327984bda08b722a4ef"
      ],
      [
        101426,
        "f9e46189f40ce80a1dca73a3a1bba3140b7f20edcaa64876e5a4ccc3544d82df",
        "34aee9c41746e33254551adb2f009ff0b321a897",
        "7db0bbdfc1c3377b40d5f9c42cc8c54559aa391af8f3a1ab3e962ab482e90866"
      ],
      [
        100795,
        "2fbb665f2d8b644ae1b303832552884b6010b03879e573f6fb45fc79f3df89dd",
        "f86b89ef974daa013628aa409745571cb0c36bd6",
        "36e52896843060766fe1813b9f56a5845ab1cf0b6d3b46faee3a98514220d0c2"
      ],
      [
        2404,
        "7e80c0556b4d6a5fd548c800aaf10dd8c81cabc52886bd96d77c5d027a4a99d2",
        "612ad9b2bfdc44850ee4310ee0694bcb866d66d7",
        "237ce2c2b4ade5428f1b12a2c1e725049c376b1d20e4146a6aa14da648437c4c"
      ],
      [
        21295,
        "742e52568f7b080024260bc45aec927de6a983c6bd902b74d02268659251a518",
        "e67c5675d4a1f68457d66458468c83c655a73363",
        "c77d7bc067987e9743a35ad432c7839fd67ad6ae2c6eab857b2b7e6ebbb089b0"
      ],
      [
        942,
        "0d32b6ab4b9d4605134f2de821acf90841ddebac0b02dc63e2102a89090c35db",
        "7a65db3851bf6f008ad8941fa12fa85141718e65",
        "ce9d7be75c9c765c1fe1ce5882989bfd480094b737614efd4b528ec9625b386d"
      ]
    ]
  },
  {
    "case": "MISSING_DIFF",
    "verdict": "DIFF_EXACT",
    "before": "db8f1d2ba6bc5e375bd404130d4cb371c957efd74f5ead0349ea469683b117de",
    "head": "efa5f706e3e6b0aa92b07006fbc2da9508892dc1d24f1f3f3332006c605ac2e8",
    "beforeTree": "407014d84f3a70b50454168dd6f718bc07fd9de59ca8e9e971addd184bf8655f",
    "tree": "1b6069ec7a2677562ebb82cf91e474d52efd5e3fb60f50d2e009b5b794f9f78b",
    "priorRows": 782,
    "rows": 786,
    "priorLeaves": 714,
    "leaves": 718,
    "conventional": 332,
    "raw": [
      [
        263,
        "7f002ad672379c74bd5f059206e15fbdda9090e1651a7c3ce7de5da4ee2e6d57",
        "b7e8ed055b0b69f5699ea17c7281f62a3d066530",
        "d7b59c1ba01ab9151ea5ee3640ef4e40041e545db707b999bce02c4c95ccc894"
      ],
      [
        190,
        "d31588cc1a6c52bc299734ca7da5020ea371d0c10e17f0d931e2610b925a6d48",
        "1dd34183748b36a8eb5e093cfdbea44159686e7e",
        "ad9d7a32d6f66320dda6bfc591d74746382336c130bcc327984bda08b722a4ef"
      ],
      [
        101426,
        "f08e98e95883cf063bcd7cbe64fb46f98708292bc48dcb7cff16695f42ac57b1",
        "f1cef7f25821ef0814c83ae9bbbe0b17f49c243d",
        "6140f7ddac8e08d50d9e45fbaad55c7b3d6db4cc2c6f360a8ce1a6d3c737cb86"
      ],
      [
        100795,
        "2fbb665f2d8b644ae1b303832552884b6010b03879e573f6fb45fc79f3df89dd",
        "f86b89ef974daa013628aa409745571cb0c36bd6",
        "36e52896843060766fe1813b9f56a5845ab1cf0b6d3b46faee3a98514220d0c2"
      ],
      [
        2488,
        "3897e6dc17b2c4d32ad2b25ffec6aad67245fdd7c52a8e404de016f2e7df13f6",
        "a88ec41751441e187269e965f93e94cb708b7291",
        "7d9a54f026919919e630c1eac4dc7f1c25c2896d76c5290b8cda90c1623b57a7"
      ],
      [
        21295,
        "742e52568f7b080024260bc45aec927de6a983c6bd902b74d02268659251a518",
        "e67c5675d4a1f68457d66458468c83c655a73363",
        "c77d7bc067987e9743a35ad432c7839fd67ad6ae2c6eab857b2b7e6ebbb089b0"
      ],
      [
        858,
        "664666d20e18e020680e53478494682ccbfe6bff46906702087a86505974060b",
        "fdecf214d5922db88beba579ee3390b0fc5f62d4",
        "3f24d78638ad3cd904220d70007a23550809ede528bc92d658cc19747cb7016d"
      ]
    ]
  },
  {
    "case": "MISSING_CONVENTIONAL",
    "verdict": "CONVENTIONAL_ROSTER",
    "before": "db8f1d2ba6bc5e375bd404130d4cb371c957efd74f5ead0349ea469683b117de",
    "head": "efa5f706e3e6b0aa92b07006fbc2da9508892dc1d24f1f3f3332006c605ac2e8",
    "beforeTree": "407014d84f3a70b50454168dd6f718bc07fd9de59ca8e9e971addd184bf8655f",
    "tree": "1b6069ec7a2677562ebb82cf91e474d52efd5e3fb60f50d2e009b5b794f9f78b",
    "priorRows": 782,
    "rows": 786,
    "priorLeaves": 714,
    "leaves": 718,
    "conventional": 331,
    "raw": [
      [
        263,
        "7f002ad672379c74bd5f059206e15fbdda9090e1651a7c3ce7de5da4ee2e6d57",
        "b7e8ed055b0b69f5699ea17c7281f62a3d066530",
        "d7b59c1ba01ab9151ea5ee3640ef4e40041e545db707b999bce02c4c95ccc894"
      ],
      [
        190,
        "d31588cc1a6c52bc299734ca7da5020ea371d0c10e17f0d931e2610b925a6d48",
        "1dd34183748b36a8eb5e093cfdbea44159686e7e",
        "ad9d7a32d6f66320dda6bfc591d74746382336c130bcc327984bda08b722a4ef"
      ],
      [
        101426,
        "f08e98e95883cf063bcd7cbe64fb46f98708292bc48dcb7cff16695f42ac57b1",
        "f1cef7f25821ef0814c83ae9bbbe0b17f49c243d",
        "6140f7ddac8e08d50d9e45fbaad55c7b3d6db4cc2c6f360a8ce1a6d3c737cb86"
      ],
      [
        100795,
        "2fbb665f2d8b644ae1b303832552884b6010b03879e573f6fb45fc79f3df89dd",
        "f86b89ef974daa013628aa409745571cb0c36bd6",
        "36e52896843060766fe1813b9f56a5845ab1cf0b6d3b46faee3a98514220d0c2"
      ],
      [
        2488,
        "3897e6dc17b2c4d32ad2b25ffec6aad67245fdd7c52a8e404de016f2e7df13f6",
        "a88ec41751441e187269e965f93e94cb708b7291",
        "7d9a54f026919919e630c1eac4dc7f1c25c2896d76c5290b8cda90c1623b57a7"
      ],
      [
        21295,
        "742e52568f7b080024260bc45aec927de6a983c6bd902b74d02268659251a518",
        "e67c5675d4a1f68457d66458468c83c655a73363",
        "c77d7bc067987e9743a35ad432c7839fd67ad6ae2c6eab857b2b7e6ebbb089b0"
      ],
      [
        942,
        "0d32b6ab4b9d4605134f2de821acf90841ddebac0b02dc63e2102a89090c35db",
        "7a65db3851bf6f008ad8941fa12fa85141718e65",
        "ce9d7be75c9c765c1fe1ce5882989bfd480094b737614efd4b528ec9625b386d"
      ]
    ]
  }
]""")


def mixed128_route_fixture(case):
    names = sorted(set(MERKLE_ROUTE_BEFORE_PATHS).union(MERKLE_ROUTE_ADDED))
    assert len(names) == 714 and shape(names) == "e1e2178a1b23ff4139d89130fe92c4808d38fddb9fabcdf897d89a6efaaca4cd"
    old_conventional = sorted(name for name in names if name.endswith((".cpp", ".hpp", ".hlsl")))
    current_conventional = sorted(
        set(old_conventional).union(name for name in MIXED128_ROUTE_ADDED if name.endswith((".cpp", ".hpp", ".hlsl")))
    )
    assert len(old_conventional) == 331 and len(current_conventional) == 332
    previous = {name: ("prior mixed128 route witness " + name + "\n").encode() for name in names}
    previous[route.MATERIAL] = canonical(
        {"scope": "MIXED128_CONVENTIONAL_OTHER_TRANSITION", "conventional": old_conventional, "version": 1}
    )
    previous[route.POLICY] = canonical(policy_for(previous))
    before_tree, before_rows = invented_tree(previous)
    previous_commit = commit(before_tree, marker="mixed128-before")
    before = blob(b"commit", previous_commit)
    current = dict(previous)
    for name in MIXED128_ROUTE_MODIFIED + MIXED128_ROUTE_ADDED:
        current[name] = ("current mixed128 route witness " + name + "\n").encode()
    material_raw = canonical(
        {"scope": "MIXED128_CONVENTIONAL_OTHER_TRANSITION", "conventional": current_conventional, "version": 1}
    )
    current[route.MATERIAL] = material_raw
    current[route.POLICY] = canonical(policy_for(current, previous))
    if case == "EXTRA_OTHER":
        current["research/private_app_cpu/owned_buffer_standalone/mixed128_extra_unenrolled.txt"] = (
            b"invented extra OTHER\n"
        )
    if case == "MISSING_TRANSITION":
        bad = json.loads(current[route.POLICY])
        bad["transition"]["added"] = bad["transition"]["added"][:-1]
        current[route.POLICY] = canonical(bad)
    if case == "MISSING_CONVENTIONAL":
        current_conventional.remove("research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp")
    current_tree, current_rows = invented_tree(current)
    current_commit = commit(current_tree, [before], marker="mixed128-current")
    head = blob(b"commit", current_commit)
    changed = sorted(name for name in set(previous) | set(current) if previous.get(name) != current.get(name))
    if case == "MISSING_DIFF":
        changed.remove(MIXED128_ROUTE_ADDED[0])
    changed_raw = ("\0".join(changed) + "\0").encode()
    return {
        "head": head,
        "before": before,
        "current_commit": current_commit,
        "previous_commit": previous_commit,
        "current_tree_raw": current_rows,
        "previous_tree_raw": before_rows,
        "changed_raw": changed_raw,
        "route_raw": current[route.POLICY],
        "material_raw": material_raw,
        "conventional": current_conventional,
        "material": material,
    }


# Current full mixed1024 source-enrollment shape, separately frozen invented full native trees.
MIXED1024_ROUTE_ADDED = tuple(
    json.loads(r"""[
  "research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp"
]""")
)
MIXED1024_ROUTE_MODIFIED = tuple(
    json.loads(r"""[
  ".gitattributes",
  ".github/workflows/clang-ram-automatic-scoped.yml",
  ".github/workflows/clang-ram-direct-command.yml",
  "LICENSING.md",
  "research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt",
  "research/private_app_cpu/owned_buffer_standalone/README.md",
  "research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py",
  "tools/ci/clang_known_calibration.py",
  "tools/ci/clang_ram_automatic_route_policy.json",
  "tools/ci/clang_ram_direct_analyzer.py",
  "tools/ci/clang_ram_direct_enrollment.json",
  "tools/ci/clang_ram_direct_material.py",
  "tools/ci/test_clang_ram_automatic_host.py",
  "tools/ci/test_clang_ram_automatic_route.py",
  "tools/ci/test_clang_ram_direct_analyzer.py",
  "tools/ci/test_clang_ram_direct_material.py"
]""")
)
MIXED1024_ROUTE_CASES = json.loads(r"""[
  {
    "before": "06144a379d4495445d1d1db0b10d5c2fd2f517397a702801caec60cb4e8a0ae8",
    "beforeTree": "ac85e1bfd318f864feb64e65540fdba1cbe7ae116aba95d406b923b122982d06",
    "case": "PASS",
    "conventional": 333,
    "delta": [
      ".gitattributes",
      ".github/workflows/clang-ram-automatic-scoped.yml",
      ".github/workflows/clang-ram-direct-command.yml",
      "LICENSING.md",
      "research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt",
      "research/private_app_cpu/owned_buffer_standalone/README.md",
      "research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py",
      "research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp",
      "tools/ci/clang_known_calibration.py",
      "tools/ci/clang_ram_automatic_route_policy.json",
      "tools/ci/clang_ram_direct_analyzer.py",
      "tools/ci/clang_ram_direct_enrollment.json",
      "tools/ci/clang_ram_direct_material.py",
      "tools/ci/test_clang_ram_automatic_host.py",
      "tools/ci/test_clang_ram_automatic_route.py",
      "tools/ci/test_clang_ram_direct_analyzer.py",
      "tools/ci/test_clang_ram_direct_material.py"
    ],
    "head": "0a05e195d37141cc254b58b2f87b867a9bf0703147dbe480f6f16f3b629b2a28",
    "leaves": 719,
    "priorLeaves": 718,
    "priorRows": 786,
    "raw": [
      [
        264,
        "3afd58c6e7b5124593e6eb47050961a3aefed05f43c8a20d8722440ee50d36e6",
        "f40732f85372929a90e7875d4e3eaba54a6f7560",
        "b7197c2655aa67fa2c08cda72159adaf01f44a99895f9953efc33c450ab663a6"
      ],
      [
        191,
        "ff51ba5e43d7f59972b046c364953eacd68120cba0e6f93eee278e7254bee937",
        "7a3ffa2de16a79dee71845241ce491362b082559",
        "a98f343163f9a14109aae06dee8aac53b02d9f5b86b5cfb2cbcf8a6434bb3afe"
      ],
      [
        101571,
        "75b3acb3778b552e70ee612f713515919afef0188013b531ae22c74b17e0b310",
        "30b7a6e8df60204f8ad2d094a1cbf627b094fa32",
        "9f4a0949f2372eae29e7ddb17010f9a17e43f9b82f2367c0443a54cfd664bfd5"
      ],
      [
        101426,
        "35cadb9f1f2dc8e8744f7393ca672041e65168fafd3478a0258d3b02265b9481",
        "3450a99b2804c0afddf9704ac3a1ee8f4cbdde5d",
        "2b44333664e5c0bba6ff05f8558b4886323730133141e82f0a42887b234088f7"
      ],
      [
        2227,
        "1b94a32f9462d912259b2d35d88da6ef527f360b520b757f873667e6417c3b74",
        "4d391d99c8e59355ef47e2d7ab46ab5a8feec0c8",
        "5272b623fdba7dd6b24f44edd3d3910ee2a162dfc6128c7fdb276de41b9d8cc4"
      ],
      [
        21360,
        "de67534735591bdb7263580a258fc202503f14a49520ee8039f17aabf243e543",
        "0ce20891e82c8ee541b16b8b8d26873f8e8ba362",
        "0c16517356e296a4fb281738bec12c5e1c0d133648915980b1e5b93e006386a6"
      ],
      [
        764,
        "cda1c71cd7995fdad0f697a755cccf5fa6a003b73d66407ca5b7d4ef7a863eb8",
        "dde9300e79381914904ded511db2fbf3a69a30f8",
        "fe82570e47bef685efa03e6e34a301ca73ba2dc41f89041209de0cbcef3aa644"
      ]
    ],
    "receipt": [
      2241,
      "2b3dab3475df8b2d06051709bb8f70601035e3f85026245a804af768971ef8d7",
      "d3f7912d78d09aa2d32b0251c14925b67acf1a62",
      "419dccbb5f3030b5bdb1762fb114c4326dabd5e58d41b0c2cf915315a170f06c"
    ],
    "rows": 787,
    "tree": "31fb4491da9fd441dc423935ebfe1411ce77695a3bdfcba5f119ec852075ffc1",
    "typed": [
      [
        ".gitattributes",
        "GATE_INPUT"
      ],
      [
        ".github/workflows/clang-ram-automatic-scoped.yml",
        "GATE_INPUT"
      ],
      [
        ".github/workflows/clang-ram-direct-command.yml",
        "GATE_INPUT"
      ],
      [
        "LICENSING.md",
        "GATE_INPUT"
      ],
      [
        "research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt",
        "OUTSIDE_SELECTED_SCOPE"
      ],
      [
        "research/private_app_cpu/owned_buffer_standalone/README.md",
        "OUTSIDE_SELECTED_SCOPE"
      ],
      [
        "research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py",
        "OUTSIDE_SELECTED_SCOPE"
      ],
      [
        "research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp",
        "ENROLLED_TRANSITION"
      ],
      [
        "tools/ci/clang_known_calibration.py",
        "GATE_INPUT"
      ],
      [
        "tools/ci/clang_ram_automatic_route_policy.json",
        "GATE_INPUT"
      ],
      [
        "tools/ci/clang_ram_direct_analyzer.py",
        "GATE_INPUT"
      ],
      [
        "tools/ci/clang_ram_direct_enrollment.json",
        "GATE_INPUT"
      ],
      [
        "tools/ci/clang_ram_direct_material.py",
        "GATE_INPUT"
      ],
      [
        "tools/ci/test_clang_ram_automatic_host.py",
        "GATE_INPUT"
      ],
      [
        "tools/ci/test_clang_ram_automatic_route.py",
        "GATE_INPUT"
      ],
      [
        "tools/ci/test_clang_ram_direct_analyzer.py",
        "GATE_INPUT"
      ],
      [
        "tools/ci/test_clang_ram_direct_material.py",
        "GATE_INPUT"
      ]
    ],
    "verdict": "PASS"
  },
  {
    "before": "06144a379d4495445d1d1db0b10d5c2fd2f517397a702801caec60cb4e8a0ae8",
    "beforeTree": "ac85e1bfd318f864feb64e65540fdba1cbe7ae116aba95d406b923b122982d06",
    "case": "EXTRA_OTHER",
    "conventional": 333,
    "delta": [
      ".gitattributes",
      ".github/workflows/clang-ram-automatic-scoped.yml",
      ".github/workflows/clang-ram-direct-command.yml",
      "LICENSING.md",
      "research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt",
      "research/private_app_cpu/owned_buffer_standalone/README.md",
      "research/private_app_cpu/owned_buffer_standalone/mixed1024_extra_unenrolled.txt",
      "research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py",
      "research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp",
      "tools/ci/clang_known_calibration.py",
      "tools/ci/clang_ram_automatic_route_policy.json",
      "tools/ci/clang_ram_direct_analyzer.py",
      "tools/ci/clang_ram_direct_enrollment.json",
      "tools/ci/clang_ram_direct_material.py",
      "tools/ci/test_clang_ram_automatic_host.py",
      "tools/ci/test_clang_ram_automatic_route.py",
      "tools/ci/test_clang_ram_direct_analyzer.py",
      "tools/ci/test_clang_ram_direct_material.py"
    ],
    "head": "b59f9fd2af77ad72b3060baeacccd5a95ff9b776237c28c066fd7e34e1c189c6",
    "leaves": 720,
    "priorLeaves": 718,
    "priorRows": 786,
    "raw": [
      [
        264,
        "c7d6001bb3586589b2fb3d0cb168b2c04d97330ee552e9745a410bbbea5dd827",
        "10263b9dc95e787e683100ba109b775771e2b635",
        "388107dca9685dc9c644d7b3eea2e9baf63d79a32ca8dda3fb7d5b6c9b8e8a9f"
      ],
      [
        191,
        "ff51ba5e43d7f59972b046c364953eacd68120cba0e6f93eee278e7254bee937",
        "7a3ffa2de16a79dee71845241ce491362b082559",
        "a98f343163f9a14109aae06dee8aac53b02d9f5b86b5cfb2cbcf8a6434bb3afe"
      ],
      [
        101728,
        "2920185c09269f6319501a4b2590248fd41faa98ba1ae7176aeb3df4860f1501",
        "34815ab4ae59ebc02eb994b4cfba3c5b97df6eef",
        "9ef1806b39052fde87bc39dc4966799ccafb8973c9c207af6ae523584af5077c"
      ],
      [
        101426,
        "35cadb9f1f2dc8e8744f7393ca672041e65168fafd3478a0258d3b02265b9481",
        "3450a99b2804c0afddf9704ac3a1ee8f4cbdde5d",
        "2b44333664e5c0bba6ff05f8558b4886323730133141e82f0a42887b234088f7"
      ],
      [
        2227,
        "1b94a32f9462d912259b2d35d88da6ef527f360b520b757f873667e6417c3b74",
        "4d391d99c8e59355ef47e2d7ab46ab5a8feec0c8",
        "5272b623fdba7dd6b24f44edd3d3910ee2a162dfc6128c7fdb276de41b9d8cc4"
      ],
      [
        21360,
        "de67534735591bdb7263580a258fc202503f14a49520ee8039f17aabf243e543",
        "0ce20891e82c8ee541b16b8b8d26873f8e8ba362",
        "0c16517356e296a4fb281738bec12c5e1c0d133648915980b1e5b93e006386a6"
      ],
      [
        844,
        "3700581f60c15d4dca771dd85cff37c6587d85e7161193c152b5ae2cca5cc907",
        "29a948977ba1a1b0887d7ba9865a6efb3b2db3ed",
        "c35c02ac61d805d0ee0a94ad2d94c3bcd6a0a5e95f3f80c056df0b134a5b383b"
      ]
    ],
    "rows": 788,
    "tree": "e68a10b24f1793d8db301ab47ba2e357593136cd419f0968cd1f189950d4848d",
    "verdict": "CURRENT_SHAPE"
  },
  {
    "before": "06144a379d4495445d1d1db0b10d5c2fd2f517397a702801caec60cb4e8a0ae8",
    "beforeTree": "ac85e1bfd318f864feb64e65540fdba1cbe7ae116aba95d406b923b122982d06",
    "case": "MISSING_TRANSITION",
    "conventional": 333,
    "delta": [
      ".gitattributes",
      ".github/workflows/clang-ram-automatic-scoped.yml",
      ".github/workflows/clang-ram-direct-command.yml",
      "LICENSING.md",
      "research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt",
      "research/private_app_cpu/owned_buffer_standalone/README.md",
      "research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py",
      "research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp",
      "tools/ci/clang_known_calibration.py",
      "tools/ci/clang_ram_automatic_route_policy.json",
      "tools/ci/clang_ram_direct_analyzer.py",
      "tools/ci/clang_ram_direct_enrollment.json",
      "tools/ci/clang_ram_direct_material.py",
      "tools/ci/test_clang_ram_automatic_host.py",
      "tools/ci/test_clang_ram_automatic_route.py",
      "tools/ci/test_clang_ram_direct_analyzer.py",
      "tools/ci/test_clang_ram_direct_material.py"
    ],
    "head": "2d3a63546022cb678f3433ad591e5a7ed5c731a543be6ddf5b2fbcb1386ddb2f",
    "leaves": 719,
    "priorLeaves": 718,
    "priorRows": 786,
    "raw": [
      [
        264,
        "14fa0321b78497929e831222ac276cb2036c37effde762b86b5401f65ca0349a",
        "1e3a02a6aad3ad36c943469c6344ac35cc382b41",
        "854cbaabe40742350b0e220830dc7c9bde7452f6840e642499eada380ab3b844"
      ],
      [
        191,
        "ff51ba5e43d7f59972b046c364953eacd68120cba0e6f93eee278e7254bee937",
        "7a3ffa2de16a79dee71845241ce491362b082559",
        "a98f343163f9a14109aae06dee8aac53b02d9f5b86b5cfb2cbcf8a6434bb3afe"
      ],
      [
        101571,
        "23ad00528923887e5335fcbb9b821715fe9a4e98cbf77577702bf9e1f1b27356",
        "c550c38ceeb5662aa60008da691dd20fb51ab46f",
        "d6ced0dc3fbbf03d2708c3e789a7a8aa8dae3d5ddfbb40610d8b33f772c7aa63"
      ],
      [
        101426,
        "35cadb9f1f2dc8e8744f7393ca672041e65168fafd3478a0258d3b02265b9481",
        "3450a99b2804c0afddf9704ac3a1ee8f4cbdde5d",
        "2b44333664e5c0bba6ff05f8558b4886323730133141e82f0a42887b234088f7"
      ],
      [
        2158,
        "ba983e95bd132d728f582794ef9446efb18d90e2c28c19a19a822a2498920b60",
        "8dd381d5dfc9c48768c43434c6e1302a3ea534f6",
        "0e671fe720c51d532f751a4ee741d7f0534cb60648a95740ef4a78649db338fa"
      ],
      [
        21360,
        "de67534735591bdb7263580a258fc202503f14a49520ee8039f17aabf243e543",
        "0ce20891e82c8ee541b16b8b8d26873f8e8ba362",
        "0c16517356e296a4fb281738bec12c5e1c0d133648915980b1e5b93e006386a6"
      ],
      [
        764,
        "cda1c71cd7995fdad0f697a755cccf5fa6a003b73d66407ca5b7d4ef7a863eb8",
        "dde9300e79381914904ded511db2fbf3a69a30f8",
        "fe82570e47bef685efa03e6e34a301ca73ba2dc41f89041209de0cbcef3aa644"
      ]
    ],
    "rows": 787,
    "tree": "fd413e91f08ffd9166b501d7fc68f585073cfa5370d81e3b3b050965c6fbf3f0",
    "verdict": "POLICY_TRANSITION"
  },
  {
    "before": "06144a379d4495445d1d1db0b10d5c2fd2f517397a702801caec60cb4e8a0ae8",
    "beforeTree": "ac85e1bfd318f864feb64e65540fdba1cbe7ae116aba95d406b923b122982d06",
    "case": "MISSING_DIFF",
    "conventional": 333,
    "delta": [
      ".gitattributes",
      ".github/workflows/clang-ram-automatic-scoped.yml",
      ".github/workflows/clang-ram-direct-command.yml",
      "LICENSING.md",
      "research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt",
      "research/private_app_cpu/owned_buffer_standalone/README.md",
      "research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py",
      "tools/ci/clang_known_calibration.py",
      "tools/ci/clang_ram_automatic_route_policy.json",
      "tools/ci/clang_ram_direct_analyzer.py",
      "tools/ci/clang_ram_direct_enrollment.json",
      "tools/ci/clang_ram_direct_material.py",
      "tools/ci/test_clang_ram_automatic_host.py",
      "tools/ci/test_clang_ram_automatic_route.py",
      "tools/ci/test_clang_ram_direct_analyzer.py",
      "tools/ci/test_clang_ram_direct_material.py"
    ],
    "head": "0a05e195d37141cc254b58b2f87b867a9bf0703147dbe480f6f16f3b629b2a28",
    "leaves": 719,
    "priorLeaves": 718,
    "priorRows": 786,
    "raw": [
      [
        264,
        "3afd58c6e7b5124593e6eb47050961a3aefed05f43c8a20d8722440ee50d36e6",
        "f40732f85372929a90e7875d4e3eaba54a6f7560",
        "b7197c2655aa67fa2c08cda72159adaf01f44a99895f9953efc33c450ab663a6"
      ],
      [
        191,
        "ff51ba5e43d7f59972b046c364953eacd68120cba0e6f93eee278e7254bee937",
        "7a3ffa2de16a79dee71845241ce491362b082559",
        "a98f343163f9a14109aae06dee8aac53b02d9f5b86b5cfb2cbcf8a6434bb3afe"
      ],
      [
        101571,
        "75b3acb3778b552e70ee612f713515919afef0188013b531ae22c74b17e0b310",
        "30b7a6e8df60204f8ad2d094a1cbf627b094fa32",
        "9f4a0949f2372eae29e7ddb17010f9a17e43f9b82f2367c0443a54cfd664bfd5"
      ],
      [
        101426,
        "35cadb9f1f2dc8e8744f7393ca672041e65168fafd3478a0258d3b02265b9481",
        "3450a99b2804c0afddf9704ac3a1ee8f4cbdde5d",
        "2b44333664e5c0bba6ff05f8558b4886323730133141e82f0a42887b234088f7"
      ],
      [
        2227,
        "1b94a32f9462d912259b2d35d88da6ef527f360b520b757f873667e6417c3b74",
        "4d391d99c8e59355ef47e2d7ab46ab5a8feec0c8",
        "5272b623fdba7dd6b24f44edd3d3910ee2a162dfc6128c7fdb276de41b9d8cc4"
      ],
      [
        21360,
        "de67534735591bdb7263580a258fc202503f14a49520ee8039f17aabf243e543",
        "0ce20891e82c8ee541b16b8b8d26873f8e8ba362",
        "0c16517356e296a4fb281738bec12c5e1c0d133648915980b1e5b93e006386a6"
      ],
      [
        696,
        "5fd399e857cbe3c1e31f2196f4d7c6b08bb07f0bb11edaa2194940ff40ee9532",
        "a648e077b15013cc1581699553ecfc61b86cd7c0",
        "00ad3a52a8dbe243383f66b7e9b592109f713540ef8ae1bddc8c91cc1e537ea7"
      ]
    ],
    "rows": 787,
    "tree": "31fb4491da9fd441dc423935ebfe1411ce77695a3bdfcba5f119ec852075ffc1",
    "verdict": "DIFF_EXACT"
  },
  {
    "before": "06144a379d4495445d1d1db0b10d5c2fd2f517397a702801caec60cb4e8a0ae8",
    "beforeTree": "ac85e1bfd318f864feb64e65540fdba1cbe7ae116aba95d406b923b122982d06",
    "case": "MISSING_CONVENTIONAL",
    "conventional": 332,
    "delta": [
      ".gitattributes",
      ".github/workflows/clang-ram-automatic-scoped.yml",
      ".github/workflows/clang-ram-direct-command.yml",
      "LICENSING.md",
      "research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt",
      "research/private_app_cpu/owned_buffer_standalone/README.md",
      "research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py",
      "research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp",
      "tools/ci/clang_known_calibration.py",
      "tools/ci/clang_ram_automatic_route_policy.json",
      "tools/ci/clang_ram_direct_analyzer.py",
      "tools/ci/clang_ram_direct_enrollment.json",
      "tools/ci/clang_ram_direct_material.py",
      "tools/ci/test_clang_ram_automatic_host.py",
      "tools/ci/test_clang_ram_automatic_route.py",
      "tools/ci/test_clang_ram_direct_analyzer.py",
      "tools/ci/test_clang_ram_direct_material.py"
    ],
    "head": "0a05e195d37141cc254b58b2f87b867a9bf0703147dbe480f6f16f3b629b2a28",
    "leaves": 719,
    "priorLeaves": 718,
    "priorRows": 786,
    "raw": [
      [
        264,
        "3afd58c6e7b5124593e6eb47050961a3aefed05f43c8a20d8722440ee50d36e6",
        "f40732f85372929a90e7875d4e3eaba54a6f7560",
        "b7197c2655aa67fa2c08cda72159adaf01f44a99895f9953efc33c450ab663a6"
      ],
      [
        191,
        "ff51ba5e43d7f59972b046c364953eacd68120cba0e6f93eee278e7254bee937",
        "7a3ffa2de16a79dee71845241ce491362b082559",
        "a98f343163f9a14109aae06dee8aac53b02d9f5b86b5cfb2cbcf8a6434bb3afe"
      ],
      [
        101571,
        "75b3acb3778b552e70ee612f713515919afef0188013b531ae22c74b17e0b310",
        "30b7a6e8df60204f8ad2d094a1cbf627b094fa32",
        "9f4a0949f2372eae29e7ddb17010f9a17e43f9b82f2367c0443a54cfd664bfd5"
      ],
      [
        101426,
        "35cadb9f1f2dc8e8744f7393ca672041e65168fafd3478a0258d3b02265b9481",
        "3450a99b2804c0afddf9704ac3a1ee8f4cbdde5d",
        "2b44333664e5c0bba6ff05f8558b4886323730133141e82f0a42887b234088f7"
      ],
      [
        2227,
        "1b94a32f9462d912259b2d35d88da6ef527f360b520b757f873667e6417c3b74",
        "4d391d99c8e59355ef47e2d7ab46ab5a8feec0c8",
        "5272b623fdba7dd6b24f44edd3d3910ee2a162dfc6128c7fdb276de41b9d8cc4"
      ],
      [
        21360,
        "de67534735591bdb7263580a258fc202503f14a49520ee8039f17aabf243e543",
        "0ce20891e82c8ee541b16b8b8d26873f8e8ba362",
        "0c16517356e296a4fb281738bec12c5e1c0d133648915980b1e5b93e006386a6"
      ],
      [
        764,
        "cda1c71cd7995fdad0f697a755cccf5fa6a003b73d66407ca5b7d4ef7a863eb8",
        "dde9300e79381914904ded511db2fbf3a69a30f8",
        "fe82570e47bef685efa03e6e34a301ca73ba2dc41f89041209de0cbcef3aa644"
      ]
    ],
    "rows": 787,
    "tree": "31fb4491da9fd441dc423935ebfe1411ce77695a3bdfcba5f119ec852075ffc1",
    "verdict": "CONVENTIONAL_ROSTER"
  }
]""")


def mixed1024_route_fixture(case):
    names = sorted(set(MERKLE_ROUTE_BEFORE_PATHS).union(MERKLE_ROUTE_ADDED, MIXED128_ROUTE_ADDED))
    assert len(names) == 718 and shape(names) == "f81f3eaa9237bad97b533f77137b0d2ef9436a3ac6f775befe22f768df1745d9"
    old_conventional = sorted(name for name in names if name.endswith((".cpp", ".hpp", ".hlsl")))
    current_conventional = sorted(
        set(old_conventional).union(name for name in MIXED1024_ROUTE_ADDED if name.endswith((".cpp", ".hpp", ".hlsl")))
    )
    assert len(old_conventional) == 332 and len(current_conventional) == 333
    previous = {name: ("prior mixed1024 route witness " + name + "\n").encode() for name in names}
    previous[route.MATERIAL] = canonical(
        {"scope": "MIXED1024_CONVENTIONAL_TRANSITION", "conventional": old_conventional, "version": 1}
    )
    previous[route.POLICY] = canonical(policy_for(previous))
    before_tree, before_rows = invented_tree(previous)
    previous_commit = commit(before_tree, marker="mixed1024-before")
    before = blob(b"commit", previous_commit)
    current = dict(previous)
    for name in MIXED1024_ROUTE_MODIFIED + MIXED1024_ROUTE_ADDED:
        current[name] = ("current mixed1024 route witness " + name + "\n").encode()
    material_raw = canonical(
        {"scope": "MIXED1024_CONVENTIONAL_TRANSITION", "conventional": current_conventional, "version": 1}
    )
    current[route.MATERIAL] = material_raw
    current[route.POLICY] = canonical(policy_for(current, previous))
    if case == "EXTRA_OTHER":
        current["research/private_app_cpu/owned_buffer_standalone/mixed1024_extra_unenrolled.txt"] = (
            b"invented extra OTHER\n"
        )
    if case == "MISSING_TRANSITION":
        bad = json.loads(current[route.POLICY])
        bad["transition"]["added"] = bad["transition"]["added"][:-1]
        current[route.POLICY] = canonical(bad)
    if case == "MISSING_CONVENTIONAL":
        current_conventional.remove("research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp")
    current_tree, current_rows = invented_tree(current)
    current_commit = commit(current_tree, [before], marker="mixed1024-current")
    head = blob(b"commit", current_commit)
    changed = sorted(name for name in set(previous) | set(current) if previous.get(name) != current.get(name))
    if case == "MISSING_DIFF":
        changed.remove(MIXED1024_ROUTE_ADDED[0])
    changed_raw = ("\0".join(changed) + "\0").encode()
    return {
        "head": head,
        "before": before,
        "current_commit": current_commit,
        "previous_commit": previous_commit,
        "current_tree_raw": current_rows,
        "previous_tree_raw": before_rows,
        "changed_raw": changed_raw,
        "route_raw": current[route.POLICY],
        "material_raw": material_raw,
        "conventional": current_conventional,
        "material": material,
    }


# Current sparse direct code-only two-source enrollment shape; frozen invented native trees.
SPARSE_DIRECT_ROUTE_ADDED = tuple(
    json.loads(r"""[
  "research/private_app_cpu/sparse_direct_read_r0_typed_controls.cpp",
  "research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp"
]""")
)
SPARSE_DIRECT_ROUTE_MODIFIED = tuple(
    json.loads(r"""[
  ".github/workflows/clang-ram-automatic-scoped.yml",
  ".github/workflows/clang-ram-direct-command.yml",
  "research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt",
  "research/private_app_cpu/owned_buffer_standalone/README.md",
  "research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py",
  "research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp",
  "research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp",
  "tools/ci/clang_known_calibration.py",
  "tools/ci/clang_ram_automatic_route_policy.json",
  "tools/ci/clang_ram_direct_analyzer.py",
  "tools/ci/clang_ram_direct_enrollment.json",
  "tools/ci/clang_ram_direct_material.py",
  "tools/ci/test_clang_ram_automatic_host.py",
  "tools/ci/test_clang_ram_automatic_route.py",
  "tools/ci/test_clang_ram_direct_analyzer.py",
  "tools/ci/test_clang_ram_direct_material.py"
]""")
)
SPARSE_DIRECT_ROUTE_CASES = json.loads(
    r"""[{"before":"ede946f4c1edf42ba8962167a6422ee12d7bc03b83f2afb9432b000d2986d3e1","beforeTree":"e80f96c0d14b0db727813a67674b323a41a67f30ccaff455de314560c93f43ac","case":"PASS","conventional":335,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/owned_buffer_standalone/README.md","research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py","research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp","research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp","research/private_app_cpu/sparse_direct_read_r0_typed_controls.cpp","research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"7d775055214c30aef143c4c4417df8220366cf840281ef21a2f2670a88e75c65","leaves":721,"priorLeaves":719,"priorRows":787,"raw":[[278,"47b41180183af2593c27b23ebb5d626845d29b9d94fe97144fca1234970d6305","dd5c1180c3e8728f3642fc2aa8bdda9a52787785","a90c138ce4f2a3efe9f1cca1437fc44f8efc135b0926e594eec1fa624a301108"],[205,"b72e80a0688cb2de025a08ceef7be76d3ac952d14cc301006a39415b3bb5b4e2","d0fa521ea187394e7edb370af08d8ffa7acc586b","e36cf3783cb6c1c49cd6640bea61e6cea461c1376ec85724d3487f4caf623e3c"],[101858,"90eaf9a64792f1e982201545fe31c643fae0ec91aa4435f396d28be10be51636","00278e188ec250da81c4b562a94f42d29484a49f","f350d04427e185ed035931af0da404d81fefbc2aa7bab2d855f5294eefdf0a94"],[101571,"68b623716de56ac6a71d87d9e9de50cf94a41c679aa54fb171046d96796cd075","2867b998e3dece36d9555736c4f555ba51462b26","5c9bfe3281885400200e1c6c76fb7c79ebd8d0988fddad587a7a5de6fef06a6d"],[2294,"a9acdd1a5ce47cc1c9d395cb9949fb58c7fc7f67d0b5e1bc58ce4d9e9d5519a1","73402516fcdb3ca4adef3081886e805fa07c2255","fb3d14e7b9626afc9a9c8eec2618da815aac04232f6b40121135c2255141b10d"],[21511,"2dd90a72740fd958af8d7c4601ace38172677878cf62810492cfff58f906a286","a0147918b9f702dc6de3990e8d83b2a360b1c594","00fb51091e18299485bc462493a4b92e5dd55cd2e52f1ef37e098847ad5edb81"],[951,"a70de949fc47c51a3bcf13fa7e86e31d32e6207e8feb6029a4463b737dc2dfe3","9c7f9bdc377b349ebb174367e123218c675f5dae","eb352e28cbb7bfbfdc558651d409355346673c787c71a97535c1541947a0cddd"]],"receipt":[2478,"92d3deb1abd14c9590b9c8520b9432b391c4c7dac6663a7a1c0e9f123fdc7eab","316148b526c64536e838f2dc9d764c41669ba977","9fe0f9aa9bf3266d629ff1fec325677dab91c5b72fc80ff64966fbba7126c59c"],"rows":789,"tree":"bed42279df66d4da47fd0df76d90c6126a8582330d18262a91a5b43a24fb3ba3","typed":[[".github/workflows/clang-ram-automatic-scoped.yml","GATE_INPUT"],[".github/workflows/clang-ram-direct-command.yml","GATE_INPUT"],["research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","OUTSIDE_SELECTED_SCOPE"],["research/private_app_cpu/owned_buffer_standalone/README.md","OUTSIDE_SELECTED_SCOPE"],["research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py","OUTSIDE_SELECTED_SCOPE"],["research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp","OUTSIDE_SELECTED_SCOPE"],["research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp","OUTSIDE_SELECTED_SCOPE"],["research/private_app_cpu/sparse_direct_read_r0_typed_controls.cpp","ENROLLED_TRANSITION"],["research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp","ENROLLED_TRANSITION"],["tools/ci/clang_known_calibration.py","GATE_INPUT"],["tools/ci/clang_ram_automatic_route_policy.json","GATE_INPUT"],["tools/ci/clang_ram_direct_analyzer.py","GATE_INPUT"],["tools/ci/clang_ram_direct_enrollment.json","GATE_INPUT"],["tools/ci/clang_ram_direct_material.py","GATE_INPUT"],["tools/ci/test_clang_ram_automatic_host.py","GATE_INPUT"],["tools/ci/test_clang_ram_automatic_route.py","GATE_INPUT"],["tools/ci/test_clang_ram_direct_analyzer.py","GATE_INPUT"],["tools/ci/test_clang_ram_direct_material.py","GATE_INPUT"]],"verdict":"PASS"},{"before":"ede946f4c1edf42ba8962167a6422ee12d7bc03b83f2afb9432b000d2986d3e1","beforeTree":"e80f96c0d14b0db727813a67674b323a41a67f30ccaff455de314560c93f43ac","case":"EXTRA_OTHER","conventional":335,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/owned_buffer_standalone/README.md","research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py","research/private_app_cpu/owned_buffer_standalone/sparse_direct_code_only_extra_unenrolled.txt","research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp","research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp","research/private_app_cpu/sparse_direct_read_r0_typed_controls.cpp","research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"27714b0977e39fd7189a685396b299c6006713348edcb80daf2d6bed2d875217","leaves":722,"priorLeaves":719,"priorRows":787,"raw":[[278,"18d8cecbd66ced9b2ed9262c90d9931228676dc6c7eef02110e3d98ce9538d4e","be9c4c6c8281550f765bbb30ba9707da3d5a6ac2","d140b76d7780429d55ca579e2e04a2a661212d39b10314f14110f5679ad8e36d"],[205,"b72e80a0688cb2de025a08ceef7be76d3ac952d14cc301006a39415b3bb5b4e2","d0fa521ea187394e7edb370af08d8ffa7acc586b","e36cf3783cb6c1c49cd6640bea61e6cea461c1376ec85724d3487f4caf623e3c"],[102029,"f1ca55d5c22188c8007759d821ba3ca37193ff58e7f3d2d65b909e92b1d0e903","a7935dfe91c0b24dfc7c74e286ae307469ff95cd","3c10dd8f4ba4828d02d25d0c986eb61f4a711e4fedfe59080f162e710985715f"],[101571,"68b623716de56ac6a71d87d9e9de50cf94a41c679aa54fb171046d96796cd075","2867b998e3dece36d9555736c4f555ba51462b26","5c9bfe3281885400200e1c6c76fb7c79ebd8d0988fddad587a7a5de6fef06a6d"],[2294,"a9acdd1a5ce47cc1c9d395cb9949fb58c7fc7f67d0b5e1bc58ce4d9e9d5519a1","73402516fcdb3ca4adef3081886e805fa07c2255","fb3d14e7b9626afc9a9c8eec2618da815aac04232f6b40121135c2255141b10d"],[21511,"2dd90a72740fd958af8d7c4601ace38172677878cf62810492cfff58f906a286","a0147918b9f702dc6de3990e8d83b2a360b1c594","00fb51091e18299485bc462493a4b92e5dd55cd2e52f1ef37e098847ad5edb81"],[1045,"fbb433eb90ef6d8b1b6cc4fe19a83a0d97a6f4fc44ed18dc5dc0222df31d76ff","9c4716ce0b40a1054a8d8250a337d77346dd60b4","a6f75e7b0565c950ffb3d4103234078254e8b31f1acc19dc0470b75e6d91963c"]],"rows":790,"tree":"22496dfd658b2b45b23922a1a0b34406969757a8d5ab3971fdedaac350b3d9ef","verdict":"CURRENT_SHAPE"},{"before":"ede946f4c1edf42ba8962167a6422ee12d7bc03b83f2afb9432b000d2986d3e1","beforeTree":"e80f96c0d14b0db727813a67674b323a41a67f30ccaff455de314560c93f43ac","case":"MISSING_TRANSITION","conventional":335,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/owned_buffer_standalone/README.md","research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py","research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp","research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp","research/private_app_cpu/sparse_direct_read_r0_typed_controls.cpp","research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"1d34bccd021aaa7607838f405f7f6b53e1a0976079516ab1fd656466db8694d0","leaves":721,"priorLeaves":719,"priorRows":787,"raw":[[278,"efd0a7a192c1359430e5a563b1d8192797aaccb1d335c11d1285d1de694fd1db","5fa7c91c758781fc49140effc492c74e48b03298","09bd46b85abc62e7b6df6e0e1af9c0c8db8298f1bf25ed4970a807eba11249e4"],[205,"b72e80a0688cb2de025a08ceef7be76d3ac952d14cc301006a39415b3bb5b4e2","d0fa521ea187394e7edb370af08d8ffa7acc586b","e36cf3783cb6c1c49cd6640bea61e6cea461c1376ec85724d3487f4caf623e3c"],[101858,"fbd8ebc00401d90c48f80d321d76c2c8d5223d38c8299b84adc253d19e8d2738","14446512a19eb0c6016c5c19060b58e96a911305","6250d17ae429331cb3e04c97aacfcf7fecffcef4eb531aa4a2f2dc18d4fd2b4b"],[101571,"68b623716de56ac6a71d87d9e9de50cf94a41c679aa54fb171046d96796cd075","2867b998e3dece36d9555736c4f555ba51462b26","5c9bfe3281885400200e1c6c76fb7c79ebd8d0988fddad587a7a5de6fef06a6d"],[2225,"a78d628eb6bc05e97374c43b538da4ef0fe2a466dd3721dc963f4846cff5ec62","c1709e707c90f850ca2b9b8c58ec4796dee73f2e","a758fe65ac2e5e2a6bca9f78c57f65e224e1610dd2d13aed287eeeba030ee537"],[21511,"2dd90a72740fd958af8d7c4601ace38172677878cf62810492cfff58f906a286","a0147918b9f702dc6de3990e8d83b2a360b1c594","00fb51091e18299485bc462493a4b92e5dd55cd2e52f1ef37e098847ad5edb81"],[951,"a70de949fc47c51a3bcf13fa7e86e31d32e6207e8feb6029a4463b737dc2dfe3","9c7f9bdc377b349ebb174367e123218c675f5dae","eb352e28cbb7bfbfdc558651d409355346673c787c71a97535c1541947a0cddd"]],"rows":789,"tree":"1883fb0512f89423803000a06c9f33f3104178c65926562b8f7cb35a2b87688f","verdict":"SHAPE_TRANSITION"},{"before":"ede946f4c1edf42ba8962167a6422ee12d7bc03b83f2afb9432b000d2986d3e1","beforeTree":"e80f96c0d14b0db727813a67674b323a41a67f30ccaff455de314560c93f43ac","case":"MISSING_DIFF","conventional":335,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/owned_buffer_standalone/README.md","research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py","research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp","research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp","research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"7d775055214c30aef143c4c4417df8220366cf840281ef21a2f2670a88e75c65","leaves":721,"priorLeaves":719,"priorRows":787,"raw":[[278,"47b41180183af2593c27b23ebb5d626845d29b9d94fe97144fca1234970d6305","dd5c1180c3e8728f3642fc2aa8bdda9a52787785","a90c138ce4f2a3efe9f1cca1437fc44f8efc135b0926e594eec1fa624a301108"],[205,"b72e80a0688cb2de025a08ceef7be76d3ac952d14cc301006a39415b3bb5b4e2","d0fa521ea187394e7edb370af08d8ffa7acc586b","e36cf3783cb6c1c49cd6640bea61e6cea461c1376ec85724d3487f4caf623e3c"],[101858,"90eaf9a64792f1e982201545fe31c643fae0ec91aa4435f396d28be10be51636","00278e188ec250da81c4b562a94f42d29484a49f","f350d04427e185ed035931af0da404d81fefbc2aa7bab2d855f5294eefdf0a94"],[101571,"68b623716de56ac6a71d87d9e9de50cf94a41c679aa54fb171046d96796cd075","2867b998e3dece36d9555736c4f555ba51462b26","5c9bfe3281885400200e1c6c76fb7c79ebd8d0988fddad587a7a5de6fef06a6d"],[2294,"a9acdd1a5ce47cc1c9d395cb9949fb58c7fc7f67d0b5e1bc58ce4d9e9d5519a1","73402516fcdb3ca4adef3081886e805fa07c2255","fb3d14e7b9626afc9a9c8eec2618da815aac04232f6b40121135c2255141b10d"],[21511,"2dd90a72740fd958af8d7c4601ace38172677878cf62810492cfff58f906a286","a0147918b9f702dc6de3990e8d83b2a360b1c594","00fb51091e18299485bc462493a4b92e5dd55cd2e52f1ef37e098847ad5edb81"],[885,"5b853062184bb948ca77aaf554e0c5d7e979aca18ff8200263407cf0c2a54991","34edf6e99d176ed4a80549437ef1bcedfca80599","eff2e8d203f08cf3c33a154508b2fc1c31527dbd69a11147a86d0d29c3fd51f7"]],"rows":789,"tree":"bed42279df66d4da47fd0df76d90c6126a8582330d18262a91a5b43a24fb3ba3","verdict":"DIFF_EXACT"},{"before":"ede946f4c1edf42ba8962167a6422ee12d7bc03b83f2afb9432b000d2986d3e1","beforeTree":"e80f96c0d14b0db727813a67674b323a41a67f30ccaff455de314560c93f43ac","case":"MISSING_CONVENTIONAL","conventional":334,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/owned_buffer_standalone/README.md","research/private_app_cpu/owned_buffer_standalone/prepare_mixed128_fixture.py","research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp","research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp","research/private_app_cpu/sparse_direct_read_r0_typed_controls.cpp","research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"7d775055214c30aef143c4c4417df8220366cf840281ef21a2f2670a88e75c65","leaves":721,"priorLeaves":719,"priorRows":787,"raw":[[278,"47b41180183af2593c27b23ebb5d626845d29b9d94fe97144fca1234970d6305","dd5c1180c3e8728f3642fc2aa8bdda9a52787785","a90c138ce4f2a3efe9f1cca1437fc44f8efc135b0926e594eec1fa624a301108"],[205,"b72e80a0688cb2de025a08ceef7be76d3ac952d14cc301006a39415b3bb5b4e2","d0fa521ea187394e7edb370af08d8ffa7acc586b","e36cf3783cb6c1c49cd6640bea61e6cea461c1376ec85724d3487f4caf623e3c"],[101858,"90eaf9a64792f1e982201545fe31c643fae0ec91aa4435f396d28be10be51636","00278e188ec250da81c4b562a94f42d29484a49f","f350d04427e185ed035931af0da404d81fefbc2aa7bab2d855f5294eefdf0a94"],[101571,"68b623716de56ac6a71d87d9e9de50cf94a41c679aa54fb171046d96796cd075","2867b998e3dece36d9555736c4f555ba51462b26","5c9bfe3281885400200e1c6c76fb7c79ebd8d0988fddad587a7a5de6fef06a6d"],[2294,"a9acdd1a5ce47cc1c9d395cb9949fb58c7fc7f67d0b5e1bc58ce4d9e9d5519a1","73402516fcdb3ca4adef3081886e805fa07c2255","fb3d14e7b9626afc9a9c8eec2618da815aac04232f6b40121135c2255141b10d"],[21511,"2dd90a72740fd958af8d7c4601ace38172677878cf62810492cfff58f906a286","a0147918b9f702dc6de3990e8d83b2a360b1c594","00fb51091e18299485bc462493a4b92e5dd55cd2e52f1ef37e098847ad5edb81"],[951,"a70de949fc47c51a3bcf13fa7e86e31d32e6207e8feb6029a4463b737dc2dfe3","9c7f9bdc377b349ebb174367e123218c675f5dae","eb352e28cbb7bfbfdc558651d409355346673c787c71a97535c1541947a0cddd"]],"rows":789,"tree":"bed42279df66d4da47fd0df76d90c6126a8582330d18262a91a5b43a24fb3ba3","verdict":"CONVENTIONAL_ROSTER"}]"""
)


def sparse_direct_route_fixture(case):
    names = sorted(
        set(MERKLE_ROUTE_BEFORE_PATHS).union(MERKLE_ROUTE_ADDED, MIXED128_ROUTE_ADDED, MIXED1024_ROUTE_ADDED)
    )
    assert len(names) == 719 and shape(names) == "c60f5dbdcf9f04281cd5a48a301ed58e59dbd04cae3f9e1ad900c64985cf3653"
    old_conventional = sorted(name for name in names if name.endswith((".cpp", ".hpp", ".hlsl")))
    current_conventional = sorted(
        set(old_conventional).union(
            name for name in SPARSE_DIRECT_ROUTE_ADDED if name.endswith((".cpp", ".hpp", ".hlsl"))
        )
    )
    assert len(old_conventional) == 333 and len(current_conventional) == 335
    previous = {name: ("prior sparse direct code-only route witness " + name + "\n").encode() for name in names}
    previous[route.MATERIAL] = canonical(
        {"scope": "SPARSE_DIRECT_CODE_ONLY_CONVENTIONAL_TRANSITION", "conventional": old_conventional, "version": 1}
    )
    previous[route.POLICY] = canonical(policy_for(previous))
    before_tree, before_rows = invented_tree(previous)
    previous_commit = commit(before_tree, marker="sparse-direct-code-only-before")
    before = blob(b"commit", previous_commit)
    current = dict(previous)
    for name in SPARSE_DIRECT_ROUTE_MODIFIED + SPARSE_DIRECT_ROUTE_ADDED:
        current[name] = ("current sparse direct code-only route witness " + name + "\n").encode()
    material_raw = canonical(
        {"scope": "SPARSE_DIRECT_CODE_ONLY_CONVENTIONAL_TRANSITION", "conventional": current_conventional, "version": 1}
    )
    current[route.MATERIAL] = material_raw
    current[route.POLICY] = canonical(policy_for(current, previous))
    if case == "EXTRA_OTHER":
        current["research/private_app_cpu/owned_buffer_standalone/sparse_direct_code_only_extra_unenrolled.txt"] = (
            b"invented extra OTHER\n"
        )
    if case == "MISSING_TRANSITION":
        bad = json.loads(current[route.POLICY])
        bad["transition"]["added"] = bad["transition"]["added"][:-1]
        current[route.POLICY] = canonical(bad)
    if case == "MISSING_CONVENTIONAL":
        current_conventional.remove("research/private_app_cpu/sparse_direct_read_r0_typed_controls.cpp")
    current_tree, current_rows = invented_tree(current)
    current_commit = commit(current_tree, [before], marker="sparse-direct-code-only-current")
    head = blob(b"commit", current_commit)
    changed = sorted(name for name in set(previous) | set(current) if previous.get(name) != current.get(name))
    if case == "MISSING_DIFF":
        changed.remove(SPARSE_DIRECT_ROUTE_ADDED[0])
    changed_raw = ("\0".join(changed) + "\0").encode()
    return {
        "head": head,
        "before": before,
        "current_commit": current_commit,
        "previous_commit": previous_commit,
        "current_tree_raw": current_rows,
        "previous_tree_raw": before_rows,
        "changed_raw": changed_raw,
        "route_raw": current[route.POLICY],
        "material_raw": material_raw,
        "conventional": current_conventional,
        "material": material,
    }


# Distinct current code-only R4b OTHER document transition. Historical 335 and earlier witnesses remain exact.
WORKLOAD_DOC_ROUTE_PATH = "docs/WORKLOAD_QUALIFICATION_PLAN.md"
WORKLOAD_DOC_ROUTE_MODIFIED = tuple(
    json.loads(
        r'[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_automatic_route.py"]'
    )
)
WORKLOAD_DOC_ROUTE_CASES = json.loads(
    r'[{"before":"8346c6ffd953d27dee4ac8c0df09f3044ecca44bb0ea0a84a5f3455eeed454a8","beforeTree":"5f7962d32dec11d70ad1432d3af09556e384e5fce8a81ecb18a0e8a528f7feae","case":"PASS","conventional":335,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","docs/WORKLOAD_QUALIFICATION_PLAN.md","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_automatic_route.py"],"head":"4021d4fad045174706631b1ff7cf20d6e0cddd966fea4999c6e711a3ad92143e","leaves":722,"priorLeaves":721,"priorRows":789,"raw":[[267,"14209371bd6bb0f21908f37307875eef393aff327d1fcfcaa1a3b1d7127eae7e","bab309935476d2ed414a8becf103ae4e70dab0c0","adcd2f3a5e4cbbcf9ec93d4c0728e1469afb97b7d27a7c9d25c129b55daac977"],[194,"992cdd0645cf67059203b175da92634a7fdf94e83b569efb6528ce42310e88d8","45323339e21403f4ee8a221e1e599379aed40f96","b7354c9e53a2844c3a3525e900efde75a3305105cab082c28111b63c3587888a"],[101971,"700fce3a893ef608ba4ca45f90a225455e9a0593461804ee24f5914780a35ddd","b7a1e26af3d0f5a5229e77c8656a196beed7b2a6","2163ee14d544ce26a4ea5542d501b079ec4770d154fe8697cd7437ce2c4f6c84"],[101858,"3b22b8cb0849123b41e6c585642eb9ecea2c31455450ddd156d306c52267042e","2a4723497e6bbf67f8ebe06a277b034f5a96867c","9144b1b851e93af18137fe647293b1ac3696e07178f2b505087581be42d85ad7"],[2195,"d3d73c37a5c861f4abb5c826a0c6fb88b655048edbaa1c808053546d6fa0e509","03e5cdf3591fbfbc6b36c41957d917d24d647ede","abcffad06d247619c051d288fdc6f5d068c280d9b8ede43dae167aa644d7b974"],[21503,"1a88353044304e605a34f03f608ff131ceef7c4d1e50ce1ee97e8e9a5831a39f","4915ca800e12ffc9347927bbc9e5614094f6b8b7","4543fd8a3a44c58b16ea7e96b2bccb16913f4ca1903635666006338c68d15141"],[296,"18c92f5105b7df145f217d4f0384f6abaf9b74bfd6c93b1261a7d77efd36c56f","f5209e18b3ba00d2898ff1431d439f156cd00155","865f530855e0d22ceb00b3d29a4ddd52c5ca4017d4ecfe5d15d4212d90b81552"]],"receipt":[1566,"058e9f930b30d677d9bafbcc692eaa87a317eb7d5253e22250ca17f329e10757","f6cde241acffd41748d4f49964906eaed28a5893","a34e29786e79dd89237fb661c85964f5b141f5eb40ef9984faf1b338fa480f17"],"rows":790,"tree":"3d6487f994334ab0eae620c05ace7b10f5f9fc39a9ea02cf81e29d44133fdaa2","typed":[[".github/workflows/clang-ram-automatic-scoped.yml","GATE_INPUT"],[".github/workflows/clang-ram-direct-command.yml","GATE_INPUT"],["docs/WORKLOAD_QUALIFICATION_PLAN.md","ENROLLED_TRANSITION"],["tools/ci/clang_known_calibration.py","GATE_INPUT"],["tools/ci/clang_ram_automatic_route_policy.json","GATE_INPUT"],["tools/ci/clang_ram_direct_analyzer.py","GATE_INPUT"],["tools/ci/test_clang_ram_automatic_route.py","GATE_INPUT"]],"verdict":"PASS"},{"before":"8346c6ffd953d27dee4ac8c0df09f3044ecca44bb0ea0a84a5f3455eeed454a8","beforeTree":"5f7962d32dec11d70ad1432d3af09556e384e5fce8a81ecb18a0e8a528f7feae","case":"EXTRA_OTHER","conventional":335,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","docs/WORKLOAD_QUALIFICATION_PLAN.md","docs/workload_plan_extra_unenrolled.txt","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_automatic_route.py"],"head":"121396fc7387d16e6f1467eac58debd029d5c5eb6ab01000d9fe2bd04b26d510","leaves":723,"priorLeaves":721,"priorRows":789,"raw":[[267,"059213a9d0122115982353d51cb11268de1bc1ad21f1292221c3dc19ed31082b","4fd516ae25c021f26a74a921ab039fd3ed3dfea1","ec6fcf1218c9ba96f9532f6caa54d7da1eebdfe30f114266548aa0ed9acdfb00"],[194,"992cdd0645cf67059203b175da92634a7fdf94e83b569efb6528ce42310e88d8","45323339e21403f4ee8a221e1e599379aed40f96","b7354c9e53a2844c3a3525e900efde75a3305105cab082c28111b63c3587888a"],[102088,"959d382ff8e3d932ed4ea7e4620dc338179164dc17f8924793c099a8c29f964b","7bc804e518572413962380cc588b64daee6b2877","4a0ef3708cdb39a204e02129a9f4652b3b7df48b7703ef2f62e7d332aaf35ea2"],[101858,"3b22b8cb0849123b41e6c585642eb9ecea2c31455450ddd156d306c52267042e","2a4723497e6bbf67f8ebe06a277b034f5a96867c","9144b1b851e93af18137fe647293b1ac3696e07178f2b505087581be42d85ad7"],[2195,"d3d73c37a5c861f4abb5c826a0c6fb88b655048edbaa1c808053546d6fa0e509","03e5cdf3591fbfbc6b36c41957d917d24d647ede","abcffad06d247619c051d288fdc6f5d068c280d9b8ede43dae167aa644d7b974"],[21503,"1a88353044304e605a34f03f608ff131ceef7c4d1e50ce1ee97e8e9a5831a39f","4915ca800e12ffc9347927bbc9e5614094f6b8b7","4543fd8a3a44c58b16ea7e96b2bccb16913f4ca1903635666006338c68d15141"],[336,"fc3d7b1d5f445981b4804da11c04761ced33c99082fd65fba22e2ada0c7ac6c7","e8b176ac2acb49893ed46b832a081bd000ff5578","820b4058dc06e506a7f577165f5119b268d500c7be9511d2392799fb281466be"]],"rows":791,"tree":"730e8948311bf2f707dbc7b98b34e614dc30e57cf025ab7a62d2613cc26ab52c","verdict":"CURRENT_SHAPE"},{"before":"8346c6ffd953d27dee4ac8c0df09f3044ecca44bb0ea0a84a5f3455eeed454a8","beforeTree":"5f7962d32dec11d70ad1432d3af09556e384e5fce8a81ecb18a0e8a528f7feae","case":"MISSING_TRANSITION","conventional":335,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","docs/WORKLOAD_QUALIFICATION_PLAN.md","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_automatic_route.py"],"head":"3ebdb2db7a379b8774f861b45cda85132680f2a8441e6f1645a0db9df8112805","leaves":722,"priorLeaves":721,"priorRows":789,"raw":[[267,"9839d1fbd051e512e406177c568018ec5aad56b206b968aa38b5016076d573b9","7fded429087f15833361b447545f62e0bd3123b0","8de666ce5bd226689d743bafcbad30df80e5d91e8ad0c9b5b29ad94f53a2e984"],[194,"992cdd0645cf67059203b175da92634a7fdf94e83b569efb6528ce42310e88d8","45323339e21403f4ee8a221e1e599379aed40f96","b7354c9e53a2844c3a3525e900efde75a3305105cab082c28111b63c3587888a"],[101971,"823165380a7bf935668bbab4d3112ce32369f3da80413807b0dceca19f1fa03a","f4cdc284a6f844283f97e3b7649ad7887e67c4a3","bd575ccc0c67e4b6b8d8f4de78aafa2e24545827882a0801d7341b2b84a48433"],[101858,"3b22b8cb0849123b41e6c585642eb9ecea2c31455450ddd156d306c52267042e","2a4723497e6bbf67f8ebe06a277b034f5a96867c","9144b1b851e93af18137fe647293b1ac3696e07178f2b505087581be42d85ad7"],[1958,"a6356bf62a175d221f383194e28355e79a0d4eeed2e238b184d613d9f88a45a7","a9460831289680bb0395d82b59b9f84628f4c427","df8c82a9c23958c9515d34f2645a07214782bf6a6722490548af9ec021d6efd4"],[21503,"1a88353044304e605a34f03f608ff131ceef7c4d1e50ce1ee97e8e9a5831a39f","4915ca800e12ffc9347927bbc9e5614094f6b8b7","4543fd8a3a44c58b16ea7e96b2bccb16913f4ca1903635666006338c68d15141"],[296,"18c92f5105b7df145f217d4f0384f6abaf9b74bfd6c93b1261a7d77efd36c56f","f5209e18b3ba00d2898ff1431d439f156cd00155","865f530855e0d22ceb00b3d29a4ddd52c5ca4017d4ecfe5d15d4212d90b81552"]],"rows":790,"tree":"9d86c62eedc29027db73db4bb677b303151174c1e10c4d0f3462086c3ffecdb6","verdict":"SHAPE_TRANSITION"},{"before":"8346c6ffd953d27dee4ac8c0df09f3044ecca44bb0ea0a84a5f3455eeed454a8","beforeTree":"5f7962d32dec11d70ad1432d3af09556e384e5fce8a81ecb18a0e8a528f7feae","case":"MISSING_DIFF","conventional":335,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_automatic_route.py"],"head":"4021d4fad045174706631b1ff7cf20d6e0cddd966fea4999c6e711a3ad92143e","leaves":722,"priorLeaves":721,"priorRows":789,"raw":[[267,"14209371bd6bb0f21908f37307875eef393aff327d1fcfcaa1a3b1d7127eae7e","bab309935476d2ed414a8becf103ae4e70dab0c0","adcd2f3a5e4cbbcf9ec93d4c0728e1469afb97b7d27a7c9d25c129b55daac977"],[194,"992cdd0645cf67059203b175da92634a7fdf94e83b569efb6528ce42310e88d8","45323339e21403f4ee8a221e1e599379aed40f96","b7354c9e53a2844c3a3525e900efde75a3305105cab082c28111b63c3587888a"],[101971,"700fce3a893ef608ba4ca45f90a225455e9a0593461804ee24f5914780a35ddd","b7a1e26af3d0f5a5229e77c8656a196beed7b2a6","2163ee14d544ce26a4ea5542d501b079ec4770d154fe8697cd7437ce2c4f6c84"],[101858,"3b22b8cb0849123b41e6c585642eb9ecea2c31455450ddd156d306c52267042e","2a4723497e6bbf67f8ebe06a277b034f5a96867c","9144b1b851e93af18137fe647293b1ac3696e07178f2b505087581be42d85ad7"],[2195,"d3d73c37a5c861f4abb5c826a0c6fb88b655048edbaa1c808053546d6fa0e509","03e5cdf3591fbfbc6b36c41957d917d24d647ede","abcffad06d247619c051d288fdc6f5d068c280d9b8ede43dae167aa644d7b974"],[21503,"1a88353044304e605a34f03f608ff131ceef7c4d1e50ce1ee97e8e9a5831a39f","4915ca800e12ffc9347927bbc9e5614094f6b8b7","4543fd8a3a44c58b16ea7e96b2bccb16913f4ca1903635666006338c68d15141"],[260,"79d99e3f940139083a2a7f6f4bbf085d0189cc58e01df2e80f0c3ddbbf1d1060","1c07fe5f057476254e7ab00fca51eda380822708","e6f4f9b54501c15ae7184eb18dade6faa8aa3e5cf755671c887516c5b71df8c1"]],"rows":790,"tree":"3d6487f994334ab0eae620c05ace7b10f5f9fc39a9ea02cf81e29d44133fdaa2","verdict":"DIFF_EXACT"},{"before":"8346c6ffd953d27dee4ac8c0df09f3044ecca44bb0ea0a84a5f3455eeed454a8","beforeTree":"5f7962d32dec11d70ad1432d3af09556e384e5fce8a81ecb18a0e8a528f7feae","case":"EXTRA_CONVENTIONAL","conventional":335,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","docs/WORKLOAD_QUALIFICATION_PLAN.md","research/private_app_cpu/workload_plan_extra_unenrolled.cpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_automatic_route.py"],"head":"ca9b45e2f035f32db1021afd694fb3fc4142eaad66b2058bb882538ca2f0a5b7","leaves":723,"priorLeaves":721,"priorRows":789,"raw":[[267,"b48b9b861d5bf699afd3faf83b1f3ebfb959b68acfc55a40dac1809d9011baab","2fbc0422041ed43d3ff717b72b785aa5283d969f","92a287719aeeae7eb0640549919eec3ee424df31fc5e1e9f0d60f280c580a38e"],[194,"992cdd0645cf67059203b175da92634a7fdf94e83b569efb6528ce42310e88d8","45323339e21403f4ee8a221e1e599379aed40f96","b7354c9e53a2844c3a3525e900efde75a3305105cab082c28111b63c3587888a"],[102108,"be0d4d50f0e0feddbac2e4d31168bf92ff0ad614d225159c4953e9543accb756","c37e9b977f84866925219ae957887b1e3ef54090","6e5543b177bf0e9eab94280e5d6b44df0330d789b0a45c73ae1b7590ccd0d2ef"],[101858,"3b22b8cb0849123b41e6c585642eb9ecea2c31455450ddd156d306c52267042e","2a4723497e6bbf67f8ebe06a277b034f5a96867c","9144b1b851e93af18137fe647293b1ac3696e07178f2b505087581be42d85ad7"],[2257,"5583d70954832c03e339a09234c0e9ff92d774ea3fdd7a69c308923fce585ef7","ebf364c3a303738958d5f0f7272f2e25c6166c02","8e5207b204f0ab743fab0a180e78be37dbb4b6581a7057285511395b08692a32"],[21503,"1a88353044304e605a34f03f608ff131ceef7c4d1e50ce1ee97e8e9a5831a39f","4915ca800e12ffc9347927bbc9e5614094f6b8b7","4543fd8a3a44c58b16ea7e96b2bccb16913f4ca1903635666006338c68d15141"],[356,"21258049af35f1a0ad15b374b3d301a13d648463ecc180659e244bdd27d487b2","ac35a417ec942548f686caaf244e29f0240f9925","a9516d9d735e842d6801cd716efa6457ea3f5eaa01e9017401ff24563f3cf21f"]],"rows":791,"tree":"e74f91a77232b9c0515670d576b2da44e9305eaf0ec58f9a342c11227ce0aa7a","verdict":"CONVENTIONAL_ROSTER"}]'
)
WORKLOAD_DOC_ROUTE_PRIOR_POLICY_PIN = (
    2294,
    "a9acdd1a5ce47cc1c9d395cb9949fb58c7fc7f67d0b5e1bc58ce4d9e9d5519a1",
    "73402516fcdb3ca4adef3081886e805fa07c2255",
    "fb3d14e7b9626afc9a9c8eec2618da815aac04232f6b40121135c2255141b10d",
)
WORKLOAD_DOC_ROUTE_CURRENT_POLICY_PIN = (
    2195,
    "d3d73c37a5c861f4abb5c826a0c6fb88b655048edbaa1c808053546d6fa0e509",
    "03e5cdf3591fbfbc6b36c41957d917d24d647ede",
    "abcffad06d247619c051d288fdc6f5d068c280d9b8ede43dae167aa644d7b974",
)
WORKLOAD_DOC_ROUTE_CONVENTIONAL_PIN = (
    21424,
    "86c8517bede9371628f3cb7e35d836ed3bd1ed2fdb343a1b80d3f43b5f04c92c",
    "b2863738dc2bc92ffe4b26f1381c23b3415e4cbe",
    "9e85c6c0c20c2389cf8caed37d315d45fec6d693af5350c633e19516c5b5f864",
)


def workload_doc_route_fixture(case):
    prior_names = sorted(
        set(MERKLE_ROUTE_BEFORE_PATHS).union(MERKLE_ROUTE_ADDED, MIXED128_ROUTE_ADDED, MIXED1024_ROUTE_ADDED)
    )
    names = sorted(set(prior_names).union(SPARSE_DIRECT_ROUTE_ADDED))
    assert len(prior_names) == 719 and len(names) == 721
    assert shape(names) == "0153ab10f95e8a2b3a8bf4721975ed73239cdd11a382c57e74a18a32d767a024"
    conventional = sorted(name for name in names if name.endswith((".cpp", ".hpp", ".hlsl")))
    assert len(conventional) == 335
    previous = {name: ("prior workload doc code-only route witness " + name + "\n").encode() for name in names}
    material_raw = canonical(
        {"scope": "WORKLOAD_DOC_CODE_ONLY_OTHER_TRANSITION", "conventional": conventional, "version": 1}
    )
    previous[route.MATERIAL] = material_raw
    previous[route.POLICY] = canonical(policy_for(previous, prior_names))
    assert _native_cap_pin(previous[route.POLICY]) == WORKLOAD_DOC_ROUTE_PRIOR_POLICY_PIN
    before_tree, before_rows = invented_tree(previous)
    previous_commit = commit(before_tree, marker="workload-doc-before")
    before = blob(b"commit", previous_commit)
    current = dict(previous)
    for name in (*WORKLOAD_DOC_ROUTE_MODIFIED, WORKLOAD_DOC_ROUTE_PATH):
        current[name] = ("current workload doc code-only route witness " + name + "\n").encode()
    current[route.POLICY] = canonical(policy_for(current, previous))
    assert _native_cap_pin(current[route.POLICY]) == WORKLOAD_DOC_ROUTE_CURRENT_POLICY_PIN
    # Invert only the two actual tracked policy fields, preserving historical 335.
    inverse = json.loads(current[route.POLICY])
    historical = json.loads(previous[route.POLICY])
    inverse["current_shape_sha256"] = historical["current_shape_sha256"]
    inverse["transition"] = historical["transition"]
    assert canonical(inverse) == previous[route.POLICY]
    if case == "EXTRA_OTHER":
        current["docs/workload_plan_extra_unenrolled.txt"] = b"invented extra OTHER\n"
    if case == "MISSING_TRANSITION":
        bad = json.loads(current[route.POLICY])
        bad["transition"] = None
        current[route.POLICY] = canonical(bad)
    if case == "EXTRA_CONVENTIONAL":
        current["research/private_app_cpu/workload_plan_extra_unenrolled.cpp"] = b"invented extra conventional\n"
        current[route.POLICY] = canonical(policy_for(current, previous))
    current_tree, current_rows = invented_tree(current)
    current_commit = commit(current_tree, [before], marker="workload-doc-current")
    head = blob(b"commit", current_commit)
    changed = sorted(name for name in set(previous) | set(current) if previous.get(name) != current.get(name))
    if case == "MISSING_DIFF":
        changed.remove(WORKLOAD_DOC_ROUTE_PATH)
    changed_raw = ("\0".join(changed) + "\0").encode()
    return {
        "head": head,
        "before": before,
        "current_commit": current_commit,
        "previous_commit": previous_commit,
        "current_tree_raw": current_rows,
        "previous_tree_raw": before_rows,
        "changed_raw": changed_raw,
        "route_raw": current[route.POLICY],
        "material_raw": material_raw,
        "conventional": conventional,
        "material": material,
    }


RAW_RECOVERY_ROUTE_ADDED = "research/private_app_cpu/real_mixed_sparse_workload_common_r0.hpp"
RAW_RECOVERY_ROUTE_MODIFIED = tuple(
    json.loads(
        r'[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/owned_buffer_standalone/README.md","research/private_app_cpu/owned_buffer_workspace_v1.hpp","research/private_app_cpu/owned_buffer_workspace_v1_tests.cpp","research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp","research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"]'
    )
)
RAW_RECOVERY_ROUTE_CASES = json.loads(
    r'[{"before":"85146b90d48821580199ca820534b052aaea59105fb5cf064f047c5a48ab9d10","beforeTree":"6466b7dea247a94040067b3890d69c75c05d55d1271c9fcaa7cd77677a607bc0","case":"PASS","conventional":336,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/owned_buffer_standalone/README.md","research/private_app_cpu/owned_buffer_workspace_v1.hpp","research/private_app_cpu/owned_buffer_workspace_v1_tests.cpp","research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp","research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp","research/private_app_cpu/real_mixed_sparse_workload_common_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"c63718765546476e25c8b3726a5802f26dff616a3f5f6c17211b11add3415a20","leaves":723,"priorLeaves":722,"priorRows":790,"raw":[[282,"4ad1d95f78de59b5f32aada7a8225cde00c6dcb3d4d086c9a7c300c786696829","bebac09bca75b8191e7daeb9eb1eb3c06ecc1e2b","84e5f8d39aadb281a9568e1cc8c46dcc5ce707c343f21fbbf2315aefda5babf5"],[209,"6c3522d7c5a8525b5d4c9f67759acbd8b69ad763169a8df9509deaa1c2624458","2b8a0c04d28811b5d34f6ecf2b78eb5c2cbecf13","0e77b11fa1402ff29e663b667b47ab673f6e0f8acdfa0408500aad26f431e5bc"],[102114,"48799e795ee926f7bb009274a727f73d462c64711e6d811fc5b1f6fe6bd4822e","7dac9fa28d84a6f2ec3d54a2fd6bba304d10800b","100aaf3f4cf42175842d0cc49b35e7f6feb0e03fcb399c701206fb93143f182c"],[101971,"120dfa17210754069f43d0ce793489639335ed4b699be271b19b256c1acbcc07","cdea27c213605807ade72210fed5f568af4354af","67077096d121840d0c3f5b832cd91449baa5d7a965d7153159d8339598fe07e8"],[2225,"7b250c6587be60a12ee17f19e278ca5b402e6f871ab1b53c9d6ed5a4189c89a9","229916f4b5cd6151d21e0be288652e8308d516f7","3981814c5a1fb8b07a5538e8315295a1e187a33259c98f7e233d96f38aee4c68"],[21591,"9e7da193ff24a87267026efabd02316aa1b9832d69a284a1818bbe0313955601","629ef2e45213c6ff651e7bd35620dcb25cb37cd5","8c4ddae17a13fd54b23c9ab379d7d0f6890628ff81d91dc39af81a0f579b32e8"],[923,"a62fd5efb5ba7ad6c8ceaf2a53d02711e0c2eeb6fed4ebf269b0fe6d60981a0a","8213fafda71837bea73bb63326f143869f2d2674","4d84f6e8fea32b8b26f1f0728429f4ebe3c0bf3e2753ac67cab27375c6b64b6b"]],"receipt":[2453,"b589769173a8f967289c8eeab0f211ae7724ca8f7b7a370eaac206a0f701271f","0d00be0f6e5aa490d3fc2428b09aaf6084aeada7","1d955574f94e207fec50c49d986fba4aedae7e3bacb499aa48ca555565fa3259"],"rows":791,"tree":"6cfc42ae3b3d15f18478b7e9a6ff06041f937b36fa471a3e30773cf95c58e9af","typed":[[".github/workflows/clang-ram-automatic-scoped.yml","GATE_INPUT"],[".github/workflows/clang-ram-direct-command.yml","GATE_INPUT"],["research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","OUTSIDE_SELECTED_SCOPE"],["research/private_app_cpu/owned_buffer_standalone/README.md","OUTSIDE_SELECTED_SCOPE"],["research/private_app_cpu/owned_buffer_workspace_v1.hpp","OUTSIDE_SELECTED_SCOPE"],["research/private_app_cpu/owned_buffer_workspace_v1_tests.cpp","OUTSIDE_SELECTED_SCOPE"],["research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp","OUTSIDE_SELECTED_SCOPE"],["research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp","OUTSIDE_SELECTED_SCOPE"],["research/private_app_cpu/real_mixed_sparse_workload_common_r0.hpp","ENROLLED_TRANSITION"],["tools/ci/clang_known_calibration.py","GATE_INPUT"],["tools/ci/clang_ram_automatic_route_policy.json","GATE_INPUT"],["tools/ci/clang_ram_direct_analyzer.py","GATE_INPUT"],["tools/ci/clang_ram_direct_enrollment.json","GATE_INPUT"],["tools/ci/clang_ram_direct_material.py","GATE_INPUT"],["tools/ci/test_clang_ram_automatic_host.py","GATE_INPUT"],["tools/ci/test_clang_ram_automatic_route.py","GATE_INPUT"],["tools/ci/test_clang_ram_direct_analyzer.py","GATE_INPUT"],["tools/ci/test_clang_ram_direct_material.py","GATE_INPUT"]],"verdict":"PASS"},{"before":"85146b90d48821580199ca820534b052aaea59105fb5cf064f047c5a48ab9d10","beforeTree":"6466b7dea247a94040067b3890d69c75c05d55d1271c9fcaa7cd77677a607bc0","case":"EXTRA_OTHER","conventional":336,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/owned_buffer_standalone/README.md","research/private_app_cpu/owned_buffer_standalone/raw_recovery_extra_unenrolled.txt","research/private_app_cpu/owned_buffer_workspace_v1.hpp","research/private_app_cpu/owned_buffer_workspace_v1_tests.cpp","research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp","research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp","research/private_app_cpu/real_mixed_sparse_workload_common_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"ce454f43e9f3fbbf2adf3378f2f6a58443e101f1a6cc1a3741dc24ce70f98daf","leaves":724,"priorLeaves":722,"priorRows":790,"raw":[[282,"f6983506092d6b92fb172b7be783c574289bba399d9cab395f0f68f066355ef4","5680d259ce00afb5b757d9d4c7487733f0d79806","c7cdc1342b47ca5ee9a00766450cc196a7bd663adb02c629862e8108e2b4309f"],[209,"6c3522d7c5a8525b5d4c9f67759acbd8b69ad763169a8df9509deaa1c2624458","2b8a0c04d28811b5d34f6ecf2b78eb5c2cbecf13","0e77b11fa1402ff29e663b667b47ab673f6e0f8acdfa0408500aad26f431e5bc"],[102274,"fc2798a2c9457503816df56967aeb5ac5b456efd6e20fd02ff4ebb02143548f3","73d5591c78fd0d762e8391c6870ebc66bc79558f","81d0fa3c24c604fda9aa26209f5249a6cd7a51b111382cb292feee59b2951d42"],[101971,"120dfa17210754069f43d0ce793489639335ed4b699be271b19b256c1acbcc07","cdea27c213605807ade72210fed5f568af4354af","67077096d121840d0c3f5b832cd91449baa5d7a965d7153159d8339598fe07e8"],[2225,"7b250c6587be60a12ee17f19e278ca5b402e6f871ab1b53c9d6ed5a4189c89a9","229916f4b5cd6151d21e0be288652e8308d516f7","3981814c5a1fb8b07a5538e8315295a1e187a33259c98f7e233d96f38aee4c68"],[21591,"9e7da193ff24a87267026efabd02316aa1b9832d69a284a1818bbe0313955601","629ef2e45213c6ff651e7bd35620dcb25cb37cd5","8c4ddae17a13fd54b23c9ab379d7d0f6890628ff81d91dc39af81a0f579b32e8"],[1006,"cb7446689cc6b2b2693088cba8802bc11a27c915f60671f075ce452bbd57c3d8","06eecbaf3d85f0d8fbbc264e443616ebd630db1a","71d06d8892eead77846ac3ac85075546017c8c5553bcbba3e63bfb680b715054"]],"receipt":null,"rows":792,"tree":"6d1efaccf6679a116f3e2394df367ab9fab79bfa980883200110361f8fe98466","typed":[],"verdict":"CURRENT_SHAPE"},{"before":"85146b90d48821580199ca820534b052aaea59105fb5cf064f047c5a48ab9d10","beforeTree":"6466b7dea247a94040067b3890d69c75c05d55d1271c9fcaa7cd77677a607bc0","case":"MISSING_TRANSITION","conventional":336,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/owned_buffer_standalone/README.md","research/private_app_cpu/owned_buffer_workspace_v1.hpp","research/private_app_cpu/owned_buffer_workspace_v1_tests.cpp","research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp","research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp","research/private_app_cpu/real_mixed_sparse_workload_common_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"bd3ac7b2b4e38cca5c9706e66413beb46e9440ac56e0689b878af4c756b19609","leaves":723,"priorLeaves":722,"priorRows":790,"raw":[[282,"181758a013a0063795a2275d363ab0f9a8939946786062e989c6508e209a1038","7a2c22d052cad4162b5dc5b2f15f7a868c467b7e","34e71047c11a2eba366ab5a377307d6472139c53c971005d0c6b166c798b36d5"],[209,"6c3522d7c5a8525b5d4c9f67759acbd8b69ad763169a8df9509deaa1c2624458","2b8a0c04d28811b5d34f6ecf2b78eb5c2cbecf13","0e77b11fa1402ff29e663b667b47ab673f6e0f8acdfa0408500aad26f431e5bc"],[102114,"a215462b807868ca2afc5a918d278aab93dc6e15bdaf9df3284e847375eb61de","2bd8eefd1454c4cc5e40f80d6081d46f1c2d1388","e9e211c061569776ec10db429e5fbd33797e7b4a41127438bf2c0ac9556f1745"],[101971,"120dfa17210754069f43d0ce793489639335ed4b699be271b19b256c1acbcc07","cdea27c213605807ade72210fed5f568af4354af","67077096d121840d0c3f5b832cd91449baa5d7a965d7153159d8339598fe07e8"],[1958,"78b715854999ded71021d2419a5624d2a5092411d15863e31d550076550c915a","8f92b76ec2713634adc94db7e29736e8f716fb98","86e792b8aafa9952956e5a8f5850c7eaf02f74539a7ef59424c6e29a5a288624"],[21591,"9e7da193ff24a87267026efabd02316aa1b9832d69a284a1818bbe0313955601","629ef2e45213c6ff651e7bd35620dcb25cb37cd5","8c4ddae17a13fd54b23c9ab379d7d0f6890628ff81d91dc39af81a0f579b32e8"],[923,"a62fd5efb5ba7ad6c8ceaf2a53d02711e0c2eeb6fed4ebf269b0fe6d60981a0a","8213fafda71837bea73bb63326f143869f2d2674","4d84f6e8fea32b8b26f1f0728429f4ebe3c0bf3e2753ac67cab27375c6b64b6b"]],"receipt":null,"rows":791,"tree":"2484a426136e848719df79c4d71e1703921ffad221fa17dcdac584915ebb5ffd","typed":[],"verdict":"SHAPE_TRANSITION"},{"before":"85146b90d48821580199ca820534b052aaea59105fb5cf064f047c5a48ab9d10","beforeTree":"6466b7dea247a94040067b3890d69c75c05d55d1271c9fcaa7cd77677a607bc0","case":"MISSING_DIFF","conventional":336,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/owned_buffer_standalone/README.md","research/private_app_cpu/owned_buffer_workspace_v1.hpp","research/private_app_cpu/owned_buffer_workspace_v1_tests.cpp","research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp","research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"c63718765546476e25c8b3726a5802f26dff616a3f5f6c17211b11add3415a20","leaves":723,"priorLeaves":722,"priorRows":790,"raw":[[282,"4ad1d95f78de59b5f32aada7a8225cde00c6dcb3d4d086c9a7c300c786696829","bebac09bca75b8191e7daeb9eb1eb3c06ecc1e2b","84e5f8d39aadb281a9568e1cc8c46dcc5ce707c343f21fbbf2315aefda5babf5"],[209,"6c3522d7c5a8525b5d4c9f67759acbd8b69ad763169a8df9509deaa1c2624458","2b8a0c04d28811b5d34f6ecf2b78eb5c2cbecf13","0e77b11fa1402ff29e663b667b47ab673f6e0f8acdfa0408500aad26f431e5bc"],[102114,"48799e795ee926f7bb009274a727f73d462c64711e6d811fc5b1f6fe6bd4822e","7dac9fa28d84a6f2ec3d54a2fd6bba304d10800b","100aaf3f4cf42175842d0cc49b35e7f6feb0e03fcb399c701206fb93143f182c"],[101971,"120dfa17210754069f43d0ce793489639335ed4b699be271b19b256c1acbcc07","cdea27c213605807ade72210fed5f568af4354af","67077096d121840d0c3f5b832cd91449baa5d7a965d7153159d8339598fe07e8"],[2225,"7b250c6587be60a12ee17f19e278ca5b402e6f871ab1b53c9d6ed5a4189c89a9","229916f4b5cd6151d21e0be288652e8308d516f7","3981814c5a1fb8b07a5538e8315295a1e187a33259c98f7e233d96f38aee4c68"],[21591,"9e7da193ff24a87267026efabd02316aa1b9832d69a284a1818bbe0313955601","629ef2e45213c6ff651e7bd35620dcb25cb37cd5","8c4ddae17a13fd54b23c9ab379d7d0f6890628ff81d91dc39af81a0f579b32e8"],[857,"6036004cb62eeb8a4f050405141d5aada0075301b36026419089b5fc522a2b97","a939aa702a631dfb0f06c031bd21d661e79daf43","701277db8c5a0c468acbe41fcd953417a036b22d5b4bfe06d950b1e6a92f1f75"]],"receipt":null,"rows":791,"tree":"6cfc42ae3b3d15f18478b7e9a6ff06041f937b36fa471a3e30773cf95c58e9af","typed":[],"verdict":"DIFF_EXACT"},{"before":"85146b90d48821580199ca820534b052aaea59105fb5cf064f047c5a48ab9d10","beforeTree":"6466b7dea247a94040067b3890d69c75c05d55d1271c9fcaa7cd77677a607bc0","case":"EXTRA_CONVENTIONAL","conventional":336,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/owned_buffer_standalone/README.md","research/private_app_cpu/owned_buffer_workspace_v1.hpp","research/private_app_cpu/owned_buffer_workspace_v1_tests.cpp","research/private_app_cpu/raw_recovery_extra_unenrolled.cpp","research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp","research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp","research/private_app_cpu/real_mixed_sparse_workload_common_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"1523bfe19452b746b827cce0a063aed06a1bea719512e551d39b91bc9054c7b2","leaves":724,"priorLeaves":722,"priorRows":790,"raw":[[282,"244289776e5dbb1a0eb231f0e716bf46bc396e3e7c799d63420fb71b02836219","2b3def530fa5c3a04a5f8b9b65a9d48ef6cdc993","c87ec82ec2b97ccf8398eabc6c821cf01e1c1cff850ee557ebdb93a110b8afef"],[209,"6c3522d7c5a8525b5d4c9f67759acbd8b69ad763169a8df9509deaa1c2624458","2b8a0c04d28811b5d34f6ecf2b78eb5c2cbecf13","0e77b11fa1402ff29e663b667b47ab673f6e0f8acdfa0408500aad26f431e5bc"],[102250,"1525987c61f105ef72a318fb45a5ff17a4aa69e8479957fe1d664e0780a615a3","228aeee5086802edd407f620ce965b1451aa8c5c","c6986a32897ff1850f37821874384531529b9045d45600cd1d218b12c33e53ac"],[101971,"120dfa17210754069f43d0ce793489639335ed4b699be271b19b256c1acbcc07","cdea27c213605807ade72210fed5f568af4354af","67077096d121840d0c3f5b832cd91449baa5d7a965d7153159d8339598fe07e8"],[2286,"2bcf6b8f3fcc3115d537845b4c1dcac10ae5102db0b07600ad2f2fad7a841599","7cf4a6efe7c7c7903cac9527550f7a564a847036","41644bb61b4ebbc72829e496662d66495831e698c9feb439ea6e77b9fda79127"],[21591,"9e7da193ff24a87267026efabd02316aa1b9832d69a284a1818bbe0313955601","629ef2e45213c6ff651e7bd35620dcb25cb37cd5","8c4ddae17a13fd54b23c9ab379d7d0f6890628ff81d91dc39af81a0f579b32e8"],[982,"4b525748a9d8ece96571acb8bcae03339e2f7338eb756c8cbf503b9f0ba75726","8b4a0d95057ed3db4dec4e0351d73b4e54457c3c","b5a81ba729914dd758596140b9634d39abe6db0e27c3c1e6babab0326c71ea22"]],"receipt":null,"rows":792,"tree":"7be7b1f940ca4ef28c76756060350f15a3e796af55481b3503ba689736856fb0","typed":[],"verdict":"CONVENTIONAL_ROSTER"}]'
)
RAW_RECOVERY_ROUTE_PRIOR_POLICY_PIN = (
    2195,
    "d3d73c37a5c861f4abb5c826a0c6fb88b655048edbaa1c808053546d6fa0e509",
    "03e5cdf3591fbfbc6b36c41957d917d24d647ede",
    "abcffad06d247619c051d288fdc6f5d068c280d9b8ede43dae167aa644d7b974",
)
RAW_RECOVERY_ROUTE_CURRENT_POLICY_PIN = (
    2225,
    "7b250c6587be60a12ee17f19e278ca5b402e6f871ab1b53c9d6ed5a4189c89a9",
    "229916f4b5cd6151d21e0be288652e8308d516f7",
    "3981814c5a1fb8b07a5538e8315295a1e187a33259c98f7e233d96f38aee4c68",
)


def raw_recovery_route_fixture(case):
    prior_names_before_doc = sorted(
        set(MERKLE_ROUTE_BEFORE_PATHS).union(
            MERKLE_ROUTE_ADDED, MIXED128_ROUTE_ADDED, MIXED1024_ROUTE_ADDED, SPARSE_DIRECT_ROUTE_ADDED
        )
    )
    prior_names = sorted(set(prior_names_before_doc).union((WORKLOAD_DOC_ROUTE_PATH,)))
    assert len(prior_names_before_doc) == 721 and len(prior_names) == 722
    assert shape(prior_names) == "a5115705c4b4ac996fd617a984bd827822aefab65291567157359e5d17324456"
    old_conventional = sorted(name for name in prior_names if name.endswith((".cpp", ".hpp", ".hlsl")))
    conventional = sorted(set(old_conventional).union((RAW_RECOVERY_ROUTE_ADDED,)))
    assert len(old_conventional) == 335 and len(conventional) == 336
    previous = {
        name: ("prior raw recovery counted-header code-only route witness " + name + "\n").encode()
        for name in prior_names
    }
    previous[route.MATERIAL] = canonical(
        {
            "scope": "INTEGRATED_RAW_RECOVERY_COUNTED_HEADER_CODE_ONLY_TRANSITION",
            "conventional": old_conventional,
            "version": 1,
        }
    )
    previous[route.POLICY] = canonical(policy_for(previous, prior_names_before_doc))
    assert _native_cap_pin(previous[route.POLICY]) == RAW_RECOVERY_ROUTE_PRIOR_POLICY_PIN
    before_tree, before_rows = invented_tree(previous)
    previous_commit = commit(before_tree, marker="raw-recovery-counted-header-before")
    before = blob(b"commit", previous_commit)
    current = dict(previous)
    for name in (*RAW_RECOVERY_ROUTE_MODIFIED, RAW_RECOVERY_ROUTE_ADDED):
        current[name] = ("current raw recovery counted-header code-only route witness " + name + "\n").encode()
    material_raw = canonical(
        {
            "scope": "INTEGRATED_RAW_RECOVERY_COUNTED_HEADER_CODE_ONLY_TRANSITION",
            "conventional": conventional,
            "version": 1,
        }
    )
    current[route.MATERIAL] = material_raw
    current[route.POLICY] = canonical(policy_for(current, previous))
    assert _native_cap_pin(current[route.POLICY]) == RAW_RECOVERY_ROUTE_CURRENT_POLICY_PIN
    # Invert only the two actual tracked policy fields, preserving historical 335.
    inverse = json.loads(current[route.POLICY])
    historical = json.loads(previous[route.POLICY])
    inverse["current_shape_sha256"] = historical["current_shape_sha256"]
    inverse["transition"] = historical["transition"]
    assert canonical(inverse) == previous[route.POLICY]
    if case == "EXTRA_OTHER":
        current["research/private_app_cpu/owned_buffer_standalone/raw_recovery_extra_unenrolled.txt"] = (
            b"invented extra OTHER\n"
        )
    if case == "MISSING_TRANSITION":
        bad = json.loads(current[route.POLICY])
        bad["transition"] = None
        current[route.POLICY] = canonical(bad)
    if case == "EXTRA_CONVENTIONAL":
        current["research/private_app_cpu/raw_recovery_extra_unenrolled.cpp"] = b"invented extra conventional\n"
        current[route.POLICY] = canonical(policy_for(current, previous))
    current_tree, current_rows = invented_tree(current)
    current_commit = commit(current_tree, [before], marker="raw-recovery-counted-header-current")
    head = blob(b"commit", current_commit)
    changed = sorted(name for name in set(previous) | set(current) if previous.get(name) != current.get(name))
    if case == "MISSING_DIFF":
        changed.remove(RAW_RECOVERY_ROUTE_ADDED)
    changed_raw = ("\0".join(changed) + "\0").encode()
    return {
        "head": head,
        "before": before,
        "current_commit": current_commit,
        "previous_commit": previous_commit,
        "current_tree_raw": current_rows,
        "previous_tree_raw": before_rows,
        "changed_raw": changed_raw,
        "route_raw": current[route.POLICY],
        "material_raw": material_raw,
        "conventional": conventional,
        "material": material,
    }


SPARSE_HELPER_ROUTE_ADDED = "research/private_app_cpu/volatile_sparse_volume_common_helpers_r0.hpp"
SPARSE_HELPER_ROUTE_MODIFIED = tuple(
    json.loads(
        r'[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp","research/private_app_cpu/volatile_sparse_volume_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"]'
    )
)
SPARSE_HELPER_ROUTE_CASES = json.loads(
    r'[{"before":"bde4d46c7ccf71a68115268d14ac7c27cf066db1b5416af1538cbb0f03c59fb9","beforeTree":"4a903192e697014095f7976baec2f27c7b0e5040fc7f8c5bb6563c75e9bc6c1f","case":"PASS","conventional":337,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/volatile_sparse_volume_common_helpers_r0.hpp","research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp","research/private_app_cpu/volatile_sparse_volume_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"6531d7aec8ca041088e47a66b0f8c4af0a9cf5c24fac462f34a5a985046cfbcb","leaves":724,"priorLeaves":723,"priorRows":791,"raw":[[276,"dac33f3e99ce3c2daee4ae189d03a199dcf5508fd255f0ba87d8ca15ea3c72e7","a4f6bc85664e6daa6fb6b356b69472e6894d0ea2","fdb494c7fd598aa5c0aaa082762f0cdf60b7dae27b873a754a8ddebaac5b8366"],[203,"fbd1b451cf41a938986517ec44131b2f801af648ceca2f4cb78fd03d6f8571f8","5647fec37955ada7436a02b76d0d85be5ce353cc","3643ea37eb26325b73728799c75c3c978e737ebafd66a753941ae136f2a7f2f3"],[102261,"5fa3cb58fbb8338c26135e1468c5f05f9f1f02a1816457c06bbb05bfb6813ab3","11f51290c364ebac880779ab8d704733b5b39297","9a445439acdc32c982c2b2857017df59fe8e0b1b30fee850573918c68b77540f"],[102114,"26f6523e42a56778aa95c03bd4ffdf81d18d8a53be67d2384f922bebe17cf835","13a7f052e8e5995ba2213b6e48450ac6a8f4d691","7be061e8d25b51307c2d5fdea0dab821caf7bef3383289d7f17efd751d14827b"],[2229,"b0b1132476127d7e55ae44e86153039099922f4b69b71b1dedf9b9878fcf077e","b3dd346f5413281171dd56afef1236774dbf7814","efe18d0dfc1094409417536e569c6bd0408ee4b9b52a9820b8f04992865c50c0"],[21646,"37bb7ad0a28e52c892ce24447e676d150eaac2bbfee0d3de0835014c9cb13b74","397c9499a9b27db7c624a5a5abdeac16913cc5c7","89d22cbe74c1e9a725e7e4c187d7e4cd6e99aa1514662a0a1d88835dfe2ddcde"],[724,"e416da0be16886b117dc278ffba6cadc34cabdf0540a8e48fa103848e37f6006","2e32e114064b43f907730642ff389623f1a292ea","bc21932465021f649625c2cac409dcb1727bcfe964e71ba26115adce42a65155"]],"receipt":[2167,"72c80094475b4e94fd423d5d4274f4476ab2e1dab8488d75a8781d1207fe6663","c60bdacc4059bdf055b6d347b13f48e76bbc1f6a","fb576a4116716d1be353b504339973928d29f7827b838fde40e1d7ed3673d279"],"rows":792,"tree":"e19df6dcc0204b7757d2a8461a380a86935fdcaac382eaad42c82246ca5f1a21","typed":[[".github/workflows/clang-ram-automatic-scoped.yml","GATE_INPUT"],[".github/workflows/clang-ram-direct-command.yml","GATE_INPUT"],["research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","OUTSIDE_SELECTED_SCOPE"],["research/private_app_cpu/volatile_sparse_volume_common_helpers_r0.hpp","ENROLLED_TRANSITION"],["research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp","OUTSIDE_SELECTED_SCOPE"],["research/private_app_cpu/volatile_sparse_volume_r0.hpp","OUTSIDE_SELECTED_SCOPE"],["tools/ci/clang_known_calibration.py","GATE_INPUT"],["tools/ci/clang_ram_automatic_route_policy.json","GATE_INPUT"],["tools/ci/clang_ram_direct_analyzer.py","GATE_INPUT"],["tools/ci/clang_ram_direct_enrollment.json","GATE_INPUT"],["tools/ci/clang_ram_direct_material.py","GATE_INPUT"],["tools/ci/test_clang_ram_automatic_host.py","GATE_INPUT"],["tools/ci/test_clang_ram_automatic_route.py","GATE_INPUT"],["tools/ci/test_clang_ram_direct_analyzer.py","GATE_INPUT"],["tools/ci/test_clang_ram_direct_material.py","GATE_INPUT"]],"verdict":"PASS"},{"before":"bde4d46c7ccf71a68115268d14ac7c27cf066db1b5416af1538cbb0f03c59fb9","beforeTree":"4a903192e697014095f7976baec2f27c7b0e5040fc7f8c5bb6563c75e9bc6c1f","case":"EXTRA_OTHER","conventional":337,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/owned_buffer_standalone/sparse_helper_extra_unenrolled.txt","research/private_app_cpu/volatile_sparse_volume_common_helpers_r0.hpp","research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp","research/private_app_cpu/volatile_sparse_volume_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"30e21643f2c2f20204ccb0e4463ba6b929dca30d13affa2284b6d8c7db629904","leaves":725,"priorLeaves":723,"priorRows":791,"raw":[[276,"864f682cc0845c1bf19c81573aeffbdd3de334586fbe6ac910b318a697e9a6f5","961a8f3d21cece5cec1ff319ccd14909fa604f76","4cba7166d586a6c6362bad51ce49d6f69a5403b73076e763ff029c4924cd9278"],[203,"fbd1b451cf41a938986517ec44131b2f801af648ceca2f4cb78fd03d6f8571f8","5647fec37955ada7436a02b76d0d85be5ce353cc","3643ea37eb26325b73728799c75c3c978e737ebafd66a753941ae136f2a7f2f3"],[102422,"72974cb86d68175a0e1c05917c2b1256226e1445ebcd05de4fb7858cca139ecc","ce8df478c0ed7bd0320256ce7cdac48c0ec059f5","10b6445d7957b40e05a36699409fed3f8c18c33805a05e37e63706f8cf227860"],[102114,"26f6523e42a56778aa95c03bd4ffdf81d18d8a53be67d2384f922bebe17cf835","13a7f052e8e5995ba2213b6e48450ac6a8f4d691","7be061e8d25b51307c2d5fdea0dab821caf7bef3383289d7f17efd751d14827b"],[2229,"b0b1132476127d7e55ae44e86153039099922f4b69b71b1dedf9b9878fcf077e","b3dd346f5413281171dd56afef1236774dbf7814","efe18d0dfc1094409417536e569c6bd0408ee4b9b52a9820b8f04992865c50c0"],[21646,"37bb7ad0a28e52c892ce24447e676d150eaac2bbfee0d3de0835014c9cb13b74","397c9499a9b27db7c624a5a5abdeac16913cc5c7","89d22cbe74c1e9a725e7e4c187d7e4cd6e99aa1514662a0a1d88835dfe2ddcde"],[808,"35b0d2b49c14cc2efb69f8f40f6d1b1d39a3aca1d68469d1017bf26707d05a5f","93e37a217729df1313f66fe6f7efc9992481096e","070f4b437c2fee873ea290c65c4080f9b8eb0a45553c7d9260588de8028f71aa"]],"receipt":null,"rows":793,"tree":"d836d9e0c24d67c7b5ea8fed1976bbdd8e27ed0a9ca486c1f5c64a9bc1211f10","typed":[],"verdict":"CURRENT_SHAPE"},{"before":"bde4d46c7ccf71a68115268d14ac7c27cf066db1b5416af1538cbb0f03c59fb9","beforeTree":"4a903192e697014095f7976baec2f27c7b0e5040fc7f8c5bb6563c75e9bc6c1f","case":"MISSING_TRANSITION","conventional":337,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/volatile_sparse_volume_common_helpers_r0.hpp","research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp","research/private_app_cpu/volatile_sparse_volume_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"dd58eb5918c7edb1ca2188f80fe624da6da94cac9f287310dad5ec3dc5c5ad78","leaves":724,"priorLeaves":723,"priorRows":791,"raw":[[276,"71761adfa89e4ea7df3c479b4d0b7bf962b0ac53d8c5a0c55d453c20d3544954","9e12b46762fd95932247e743438705a4ee8b11b9","3054738e6d4fc9cbd291f702ca0474bebdd9058ac8889152622e380d9e80d0cd"],[203,"fbd1b451cf41a938986517ec44131b2f801af648ceca2f4cb78fd03d6f8571f8","5647fec37955ada7436a02b76d0d85be5ce353cc","3643ea37eb26325b73728799c75c3c978e737ebafd66a753941ae136f2a7f2f3"],[102261,"71aa38a76bf93222d70fa84d73b4b7316e05fc98a4f53652bf6e3b08234d2eda","370e6dac2d01c0aaba5ee4c5347a009c415a42e5","4e8e8e8dfd6c37dbfae9bff7dd042a40fd3d9b033896e6e4ab0d289b667000a0"],[102114,"26f6523e42a56778aa95c03bd4ffdf81d18d8a53be67d2384f922bebe17cf835","13a7f052e8e5995ba2213b6e48450ac6a8f4d691","7be061e8d25b51307c2d5fdea0dab821caf7bef3383289d7f17efd751d14827b"],[1958,"62853a0123f30fe45bb79d5a75779e5290549a7589a317fb7105106c3ec25b28","90877160bde14bc6c08af398f20888ce4ffaa78c","376c11af3d4ee6122954d6a182159adf75988b49fcb506658cb799cda022ae88"],[21646,"37bb7ad0a28e52c892ce24447e676d150eaac2bbfee0d3de0835014c9cb13b74","397c9499a9b27db7c624a5a5abdeac16913cc5c7","89d22cbe74c1e9a725e7e4c187d7e4cd6e99aa1514662a0a1d88835dfe2ddcde"],[724,"e416da0be16886b117dc278ffba6cadc34cabdf0540a8e48fa103848e37f6006","2e32e114064b43f907730642ff389623f1a292ea","bc21932465021f649625c2cac409dcb1727bcfe964e71ba26115adce42a65155"]],"receipt":null,"rows":792,"tree":"782e5982b625e516483d87d73c83e15bf6db14c25337593e02b04c261fa026d4","typed":[],"verdict":"SHAPE_TRANSITION"},{"before":"bde4d46c7ccf71a68115268d14ac7c27cf066db1b5416af1538cbb0f03c59fb9","beforeTree":"4a903192e697014095f7976baec2f27c7b0e5040fc7f8c5bb6563c75e9bc6c1f","case":"MISSING_DIFF","conventional":337,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp","research/private_app_cpu/volatile_sparse_volume_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"6531d7aec8ca041088e47a66b0f8c4af0a9cf5c24fac462f34a5a985046cfbcb","leaves":724,"priorLeaves":723,"priorRows":791,"raw":[[276,"dac33f3e99ce3c2daee4ae189d03a199dcf5508fd255f0ba87d8ca15ea3c72e7","a4f6bc85664e6daa6fb6b356b69472e6894d0ea2","fdb494c7fd598aa5c0aaa082762f0cdf60b7dae27b873a754a8ddebaac5b8366"],[203,"fbd1b451cf41a938986517ec44131b2f801af648ceca2f4cb78fd03d6f8571f8","5647fec37955ada7436a02b76d0d85be5ce353cc","3643ea37eb26325b73728799c75c3c978e737ebafd66a753941ae136f2a7f2f3"],[102261,"5fa3cb58fbb8338c26135e1468c5f05f9f1f02a1816457c06bbb05bfb6813ab3","11f51290c364ebac880779ab8d704733b5b39297","9a445439acdc32c982c2b2857017df59fe8e0b1b30fee850573918c68b77540f"],[102114,"26f6523e42a56778aa95c03bd4ffdf81d18d8a53be67d2384f922bebe17cf835","13a7f052e8e5995ba2213b6e48450ac6a8f4d691","7be061e8d25b51307c2d5fdea0dab821caf7bef3383289d7f17efd751d14827b"],[2229,"b0b1132476127d7e55ae44e86153039099922f4b69b71b1dedf9b9878fcf077e","b3dd346f5413281171dd56afef1236774dbf7814","efe18d0dfc1094409417536e569c6bd0408ee4b9b52a9820b8f04992865c50c0"],[21646,"37bb7ad0a28e52c892ce24447e676d150eaac2bbfee0d3de0835014c9cb13b74","397c9499a9b27db7c624a5a5abdeac16913cc5c7","89d22cbe74c1e9a725e7e4c187d7e4cd6e99aa1514662a0a1d88835dfe2ddcde"],[654,"282eb40218d3ea031b9aa57f6f244fd3a3a0d2e7ae2f07dc6d130d8ceac6ec01","1a7af512ef409273e32d3e77018ef4b56f1e56ae","4ef53d16d459263571cf75dec18627513fee07ceb19c501c39847c1ce35a6c41"]],"receipt":null,"rows":792,"tree":"e19df6dcc0204b7757d2a8461a380a86935fdcaac382eaad42c82246ca5f1a21","typed":[],"verdict":"DIFF_EXACT"},{"before":"bde4d46c7ccf71a68115268d14ac7c27cf066db1b5416af1538cbb0f03c59fb9","beforeTree":"4a903192e697014095f7976baec2f27c7b0e5040fc7f8c5bb6563c75e9bc6c1f","case":"EXTRA_CONVENTIONAL","conventional":337,"delta":[".github/workflows/clang-ram-automatic-scoped.yml",".github/workflows/clang-ram-direct-command.yml","research/private_app_cpu/owned_buffer_standalone/CMakeLists.txt","research/private_app_cpu/sparse_helper_extra_unenrolled.cpp","research/private_app_cpu/volatile_sparse_volume_common_helpers_r0.hpp","research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp","research/private_app_cpu/volatile_sparse_volume_r0.hpp","tools/ci/clang_known_calibration.py","tools/ci/clang_ram_automatic_route_policy.json","tools/ci/clang_ram_direct_analyzer.py","tools/ci/clang_ram_direct_enrollment.json","tools/ci/clang_ram_direct_material.py","tools/ci/test_clang_ram_automatic_host.py","tools/ci/test_clang_ram_automatic_route.py","tools/ci/test_clang_ram_direct_analyzer.py","tools/ci/test_clang_ram_direct_material.py"],"head":"bc1345edc6d450cfb06db8f7bc262711b41393781a926ec1543dbc4e4ceb403e","leaves":725,"priorLeaves":723,"priorRows":791,"raw":[[276,"c29297ab05e510587e461eb2676c3643f5e18c84fd289d2afe1230c1715d5ee5","0b836b242387d2ff888f70276b7d90c4b868de18","0545fac56ecc464942abef90cb58bff58a8c257be0a215813056260fa71d8525"],[203,"fbd1b451cf41a938986517ec44131b2f801af648ceca2f4cb78fd03d6f8571f8","5647fec37955ada7436a02b76d0d85be5ce353cc","3643ea37eb26325b73728799c75c3c978e737ebafd66a753941ae136f2a7f2f3"],[102398,"f3ddfddd3810541ada522359e297cdd06c5202c34fdeec7fafd33350e547e392","773c73dc26f00f1a86efa1156923f41fd0befc02","8e27bdad4c58c4df997508ffb8ae49a71a220ceff06917d22b0c0b3651034704"],[102114,"26f6523e42a56778aa95c03bd4ffdf81d18d8a53be67d2384f922bebe17cf835","13a7f052e8e5995ba2213b6e48450ac6a8f4d691","7be061e8d25b51307c2d5fdea0dab821caf7bef3383289d7f17efd751d14827b"],[2291,"80c8a1efe989a5d467278b00345a769f36ef26879eee04ba66c6583b46ceb659","0ef2b359da9bfc450f67245589f4127e76b8eb5c","e6aff456d8f7db32fe873d70046b5cef87558cb2c3bdaab2493e666dad9fa2a4"],[21646,"37bb7ad0a28e52c892ce24447e676d150eaac2bbfee0d3de0835014c9cb13b74","397c9499a9b27db7c624a5a5abdeac16913cc5c7","89d22cbe74c1e9a725e7e4c187d7e4cd6e99aa1514662a0a1d88835dfe2ddcde"],[784,"c41492c823fcc078323791eaa64223b8381a0716b397820dbbe1a07d9433e285","480ee48d970facaeab275dc04e2fec73aa3b1718","154277f5a464a400dba6f91ae6db9bc24a466d3f9b21f3661c2c4153103fd78f"]],"receipt":null,"rows":793,"tree":"cc55d42c9e5b2e97b0b17c011df9921f9dd278084c75c6ce92bc9ccc0b62b102","typed":[],"verdict":"CONVENTIONAL_ROSTER"}]'
)
SPARSE_HELPER_ROUTE_PRIOR_POLICY_PIN = (
    2225,
    "7b250c6587be60a12ee17f19e278ca5b402e6f871ab1b53c9d6ed5a4189c89a9",
    "229916f4b5cd6151d21e0be288652e8308d516f7",
    "3981814c5a1fb8b07a5538e8315295a1e187a33259c98f7e233d96f38aee4c68",
)
SPARSE_HELPER_ROUTE_CURRENT_POLICY_PIN = (
    2229,
    "b0b1132476127d7e55ae44e86153039099922f4b69b71b1dedf9b9878fcf077e",
    "b3dd346f5413281171dd56afef1236774dbf7814",
    "efe18d0dfc1094409417536e569c6bd0408ee4b9b52a9820b8f04992865c50c0",
)


def sparse_counted_helper_route_fixture(case):
    prior_names_before_raw_recovery = sorted(
        set(MERKLE_ROUTE_BEFORE_PATHS).union(
            MERKLE_ROUTE_ADDED,
            MIXED128_ROUTE_ADDED,
            MIXED1024_ROUTE_ADDED,
            SPARSE_DIRECT_ROUTE_ADDED,
            (WORKLOAD_DOC_ROUTE_PATH,),
        )
    )
    prior_names = sorted(set(prior_names_before_raw_recovery).union((RAW_RECOVERY_ROUTE_ADDED,)))
    assert len(prior_names_before_raw_recovery) == 722 and len(prior_names) == 723
    assert shape(prior_names) == "9c8d737cd26f92ffe4d2b40ab6db510546df1096b2d4be7df5c32df9d4ae42dd"
    old_conventional = sorted(name for name in prior_names if name.endswith((".cpp", ".hpp", ".hlsl")))
    conventional = sorted(set(old_conventional).union((SPARSE_HELPER_ROUTE_ADDED,)))
    assert len(old_conventional) == 336 and len(conventional) == 337
    previous = {
        name: ("prior sparse counted-helper code-only route witness " + name + "\n").encode() for name in prior_names
    }
    previous[route.MATERIAL] = canonical(
        {"scope": "SPARSE_COUNTED_HELPER_CODE_ONLY_TRANSITION", "conventional": old_conventional, "version": 1}
    )
    previous[route.POLICY] = canonical(policy_for(previous, prior_names_before_raw_recovery))
    assert _native_cap_pin(previous[route.POLICY]) == SPARSE_HELPER_ROUTE_PRIOR_POLICY_PIN
    before_tree, before_rows = invented_tree(previous)
    previous_commit = commit(before_tree, marker="sparse-counted-helper-before")
    before = blob(b"commit", previous_commit)
    current = dict(previous)
    for name in (*SPARSE_HELPER_ROUTE_MODIFIED, SPARSE_HELPER_ROUTE_ADDED):
        current[name] = ("current sparse counted-helper code-only route witness " + name + "\n").encode()
    material_raw = canonical(
        {"scope": "SPARSE_COUNTED_HELPER_CODE_ONLY_TRANSITION", "conventional": conventional, "version": 1}
    )
    current[route.MATERIAL] = material_raw
    current[route.POLICY] = canonical(policy_for(current, previous))
    assert _native_cap_pin(current[route.POLICY]) == SPARSE_HELPER_ROUTE_CURRENT_POLICY_PIN
    # Invert only the two actual tracked policy fields, preserving historical 336.
    inverse = json.loads(current[route.POLICY])
    historical = json.loads(previous[route.POLICY])
    inverse["current_shape_sha256"] = historical["current_shape_sha256"]
    inverse["transition"] = historical["transition"]
    assert canonical(inverse) == previous[route.POLICY]
    if case == "EXTRA_OTHER":
        current["research/private_app_cpu/owned_buffer_standalone/sparse_helper_extra_unenrolled.txt"] = (
            b"invented extra OTHER\n"
        )
    if case == "MISSING_TRANSITION":
        bad = json.loads(current[route.POLICY])
        bad["transition"] = None
        current[route.POLICY] = canonical(bad)
    if case == "EXTRA_CONVENTIONAL":
        current["research/private_app_cpu/sparse_helper_extra_unenrolled.cpp"] = b"invented extra conventional\n"
        current[route.POLICY] = canonical(policy_for(current, previous))
    current_tree, current_rows = invented_tree(current)
    current_commit = commit(current_tree, [before], marker="sparse-counted-helper-current")
    head = blob(b"commit", current_commit)
    changed = sorted(name for name in set(previous) | set(current) if previous.get(name) != current.get(name))
    if case == "MISSING_DIFF":
        changed.remove(SPARSE_HELPER_ROUTE_ADDED)
    changed_raw = ("\0".join(changed) + "\0").encode()
    return {
        "head": head,
        "before": before,
        "current_commit": current_commit,
        "previous_commit": previous_commit,
        "current_tree_raw": current_rows,
        "previous_tree_raw": before_rows,
        "changed_raw": changed_raw,
        "route_raw": current[route.POLICY],
        "material_raw": material_raw,
        "conventional": conventional,
        "material": material,
    }


class AutomaticRouteTests(unittest.TestCase):
    def assert_hold(self, arguments):
        with self.assertRaises((route.RouteHold, material.MaterialHold)):
            route.classify(**arguments)

    def test_exact_context_and_refusals(self):
        env = environment()
        self.assertEqual(route.context(env), {"head": "a" * 64, "before": "b" * 64, "run": "7"})

        class InventedString(str):
            pass

        for bad in (
            dict(env, GITHUB_ACTIONS=InventedString("true")),
            {InventedString(key) if key == "GITHUB_ACTIONS" else key: value for key, value in env.items()},
        ):
            with self.assertRaises(route.RouteHold):
                route.context(bad)
        cases = (
            ("GITHUB_WORKFLOW_REF", route.REPOSITORY + "/old.yml@refs/heads/main"),
            ("GITHUB_JOB", "qualify-direct-cpu"),
            ("GITHUB_ACTOR", "other"),
            ("GITHUB_TRIGGERING_ACTOR", "other"),
            ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_EVENT_NAME", "workflow_dispatch"),
            ("GITHUB_RUN_ATTEMPT", "2"),
            ("FLITZ_CALIBRATION_PUBLIC", "private:true"),
            ("GITHUB_SHA", "a" * 40),
            ("FLITZ_AUTO_EXPECTED_BEFORE", "0" * 64),
            ("FLITZ_AUTO_EXPECTED_BEFORE", "a" * 64),
            ("GH_TOKEN", "invented"),
            ("CODEQL_TEST", "invented"),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                changed = dict(env)
                changed[field] = value
                with self.assertRaises(route.RouteHold):
                    route.context(changed)

    def test_exact_event_and_refusals(self):
        self.assertEqual(
            route.event_claim(canonical(event()), "a" * 64, "b" * 64),
            {"head": "a" * 64, "before": "b" * 64, "commits": 1},
        )
        for field in ("created", "deleted", "forced"):
            value = event()
            value[field] = True
            with self.subTest(field=field), self.assertRaises(route.RouteHold):
                route.event_claim(canonical(value), "a" * 64, "b" * 64)
        for edit in (
            lambda v: v["commits"].append(v["commits"][0]),
            lambda v: v["commits"][0].update(distinct=False),
            lambda v: v["head_commit"].update(distinct=False),
            lambda v: v.update(after="c" * 64),
            lambda v: v.update(before="c" * 64),
            lambda v: v["sender"].update(login="foreign"),
        ):
            value = event()
            edit(value)
            with self.assertRaises(route.RouteHold):
                route.event_claim(canonical(value), "a" * 64, "b" * 64)

    def test_native_complete_routes(self):
        self.assertEqual(len(route.GATE_INPUTS), 26)
        self.assertIn("tools/ci/clang_ram_automatic_host.py", route.GATE_INPUTS)
        self.assertIn("tools/ci/test_clang_ram_automatic_host.py", route.GATE_INPUTS)
        cases = (
            ({"README.md": b"edit"}, False, "NOT_SELECTED"),
            ({"README.md": b"edit", "docs/README.md": b"edit"}, False, "NOT_SELECTED"),
            ({route.SELECTED[0]: b"edit"}, False, "PILOT"),
            ({"research/outside.cpp": b"edited"}, False, "PILOT"),
            ({".gitattributes": b"edit"}, False, "PILOT"),
            ({"README.md": b"edit", route.SELECTED[0]: b"edit"}, False, "PILOT"),
            ({"new-invented.txt": b"new"}, True, "PILOT"),
            ({"private-invented.txt": None}, True, "PILOT"),
        )
        for edits, transition, decision in cases:
            with self.subTest(edits=tuple(edits)):
                result = route.classify(**fixture(edits, transition=transition))
                self.assertEqual(result["decision"], decision)
                self.assertEqual(result["shape_changed"], transition)
                self.assertEqual((result["selected_tu"], result["selected_roles"]), (7, 12))
                self.assertEqual(
                    (result["scanner"], result["upload"], result["repository_coverage"]), ("NO", "NO", "UNASSESSED")
                )

    def test_native_geometry_and_diff_refusals(self):
        edits = {route.SELECTED[0]: b"edit"}
        original = fixture(edits)
        changed = dict(original)
        changed["current_commit"] += b"x"
        self.assert_hold(changed)
        changed = dict(original)
        tree = material.commit_tree(original["current_commit"], original["head"])
        changed["current_commit"] = commit(tree, [original["before"], "c" * 64])
        changed["head"] = blob(b"commit", changed["current_commit"])
        self.assert_hold(changed)
        changed = dict(original)
        changed["previous_commit"] += b"x"
        self.assert_hold(changed)
        for field in ("current_tree_raw", "previous_tree_raw"):
            changed = dict(original)
            changed[field] = changed[field][:-1]
            self.assert_hold(changed)
        changed = dict(original)
        changed["changed_raw"] *= 2
        self.assert_hold(changed)
        changed = dict(original)
        changed["changed_raw"] = b""
        self.assert_hold(changed)
        changed = dict(original)
        changed["changed_raw"] += b"invented.txt\0"
        self.assert_hold(changed)
        changed = dict(original)
        changed["changed_raw"] = b"../refused\0"
        self.assert_hold(changed)
        changed = dict(original)
        changed["current_tree_raw"] = changed["current_tree_raw"].replace(b"100644 blob", b"100755 blob", 1)
        self.assert_hold(changed)
        self.assert_hold(fixture({}))
        # The expanded native parser must not change this leaf or exact-path roster cap.
        self.assertEqual(material.MAX_NATIVE_ROWS, 832)
        self.assertEqual(material.MAX_ROWS, 768)
        cases = (
            (
                "N526_HISTORICAL",
                "8df951ce2333111b781f794722798d6c9ea91d35f56660bd0d40e97abe2cb7f4",
                526,
                (
                    47340,
                    "105c7b85bbdd60df2fb9710edd422cfab9498976e33634985345945e5cd8209b",
                    "7166d15153453557c604422ee13f418addfccdb9",
                    "654ebc0b89dd2011197371cc5ba666451afb8c40dafe35843d5632981ecbd546",
                ),
                "PASS",
            ),
            (
                "N768_FLAT",
                "e747ac35e92c790ab5f821d56366b3551c9fb3cd51b5fc53c0bf0b7f49ff3917",
                768,
                (
                    69120,
                    "637a00c322676144eb2bc1efe7af8a6c0734b41aa99344039551997821afbdb6",
                    "1f89d770fe337017199ac17e815f4961e7eb3974",
                    "e843886e4fd1b9cdb625ea4d057d4fd0bb59c8a23f59d5f67e31b0a283f11493",
                ),
                "PASS",
            ),
            (
                "N769_ONE_DIR",
                "0a870d581d961ce385e44d922a08dfbb78f9dbd173460446fe540e66b4064af3",
                768,
                (
                    69207,
                    "4b73134fe1e815065925271e7ea195934d6e045a8830cba8162d1f51d47a05e4",
                    "65b1b54788bc67dac9c1e1ad2e55929509362115",
                    "a840e8e9ac0e1a708edb67f036c3aff09118347e2fb644b6c44375df0952c341",
                ),
                "PASS",
            ),
            (
                "N832_64_DIRS",
                "814e03b397b2562c12a282961e1c56a74b49432d081ceb8456e8a2a63c176e97",
                768,
                (
                    74688,
                    "28c1203aff28274f2bc924c8332133357a609bba3b60d4fe780df7ba1cc88ec5",
                    "f2f2758aad83182eb4509b749e81621cc2a93969",
                    "647d1d624a1c2a4ec642c91837583b8dad9b018d1483fb43524a0b596d97ae05",
                ),
                "PASS",
            ),
            (
                "N769_FLAT",
                "6082147ac692c6f8b8222f2ad511e1c1dd45b41eaad531eadc233d980d08e75f",
                769,
                (
                    69210,
                    "877d053c0f853b9aa6a4a77cdf34e1707cfb5ef82e9168e8949d9547b56c6fc3",
                    "67e1a29e51462841eefd288c55e3a7a89e5a3480",
                    "c06011ab0256f5512a06eff7ad074dd1b5e48f0ffbc8e2b6beda54b23c20b0f7",
                ),
                "LEAF_SHAPE",
            ),
            (
                "N832_FLAT",
                "8b76458cd55929990386193fa5acf29eb96337c9954158243e33e87a9fe5000a",
                832,
                (
                    74880,
                    "e36ce1557cd4122eb6924d737886447e5877800ad58d14bae40a490a395a1623",
                    "be081116cc0914b9cbe684c385f9723dc5801a0a",
                    "6b3374403aaabf00d824aed8036ccb9f26d5ecb5c800f8316f62aa4fbc8fa8a1",
                ),
                "LEAF_SHAPE",
            ),
            (
                "N832_LONG_512_PATH",
                "a10971d5f3c6c3c18e26b1d05f758777720495029f946774005477bd08d12ff3",
                768,
                (
                    477408,
                    "bc285b6a0a25a635e57c23a4acda3b1c8726af939d2c507a9835f68b22f84f37",
                    "3df0bf205e3ea2b9ef02e045d1831c5651859ed9",
                    "b57bfcf5cb9e9cb24401fffb469c3d5223f13974ef48835312d8869cf41798b7",
                ),
                "PASS",
            ),
            (
                "N512_PATH",
                "6a10ffc1aebabbb9ca9c2a653a72500677d4a7010d812671ad06c1adfac6d28a",
                1,
                (
                    2108,
                    "21a809ad680e45c75ac4c2486a05d7c8191922c8a352b7e637039624814b85ac",
                    "34e41f1b8415eadd93321f12540e536eb9402aae",
                    "3b58207925252b432a11da4b4d3c0b33b251f98f906c7d9fe1d721f188d644b6",
                ),
                "PASS",
            ),
        )
        for case, expected_root, count, pin, result in cases:
            with self.subTest(cap_case=case):
                bodies = _native_cap_bodies(case)
                root, raw = invented_tree(bodies)
                self.assertEqual(root, expected_root)
                self.assertEqual(_native_cap_pin(raw), pin)
                self.assertEqual(len(bodies), count)
                if result == "PASS":
                    actual, actual_shape = route.leaves(raw, root, material)
                    self.assertEqual(actual, {name: ("100644", blob(b"blob", body)) for name, body in bodies.items()})
                    self.assertEqual(actual_shape, shape(bodies))
                else:
                    with self.assertRaisesRegex(route.RouteHold, "^" + result + "$"):
                        route.leaves(raw, root, material)
        path_cases = (
            (
                768,
                (
                    11522,
                    "437e5055bb7571b05f45827bc12f971337ffb1b366a6700885211473085a78bf",
                    "71f7108ae669856fe517221cc774051f81643b61",
                    "e5651606732af40fbe75668715fab0e1fc7652548a8ac26eb53c0dbfefe8702d",
                ),
                "PASS",
            ),
            (
                769,
                (
                    11537,
                    "a1d4eb5e01a1c5b3ef7cb160d3b6bbafa89aaffc2b29fbeb79ce6c701dbf0b46",
                    "9700e6e24206cc33867f981f379ddce77ece7fa2",
                    "83bf3afef5de25c18050c5fd2a0d03a12753cf332f5a2feb5f8d860c948caafa",
                ),
                "PATH_ROSTER",
            ),
        )
        for count, pin, result in path_cases:
            with self.subTest(path_count=count):
                names = [f"role{index:04d}.txt" for index in range(count)]
                self.assertEqual(_native_cap_pin(canonical(names)), pin)
                if result == "PASS":
                    self.assertEqual(route.exact_paths(names, material), names)
                else:
                    with self.assertRaisesRegex(route.RouteHold, "^" + result + "$"):
                        route.exact_paths(names, material)

    def test_native_shape_and_policy_refusals(self):
        self.assert_hold(fixture({"new-invented.txt": b"new"}))
        self.assert_hold(fixture({"new-invented.txt": b"new"}, transition=True, omit_policy_change=True))
        self.assert_hold(
            fixture(
                {"new-invented.txt": b"new"},
                transition=True,
                mutate_policy=lambda v: v.update(current_shape_sha256="b" * 64),
            )
        )
        self.assert_hold(fixture({route.SELECTED[0]: None}, transition=True))
        self.assert_hold(fixture({route.GATE_INPUTS[0]: None}, transition=True))
        self.assert_hold(fixture({route.SELECTED[0]: b"edit"}, mutate_policy=lambda v: v.update(extra=True)))
        self.assert_hold(
            fixture({route.SELECTED[0]: b"edit"}, mutate_policy=lambda v: v.update(doc_only=list(route.GATE_INPUTS)))
        )
        changed = fixture({route.SELECTED[0]: b"edit"})
        changed["material_raw"] += b"x"
        self.assert_hold(changed)
        changed = fixture({route.SELECTED[0]: b"edit"})
        changed["conventional"] = changed["conventional"][:-1]
        self.assert_hold(changed)
        # Exact native shape transition with 14 new OTHER roles and unchanged 331 conventional.
        self.assertEqual(
            _native_cap_pin(canonical(P0_ROUTE_BEFORE_PATHS)),
            (
                38909,
                "af3fd9f4119e61a2f61a9602be444e995f47b3bcff78e08deb328f91d52b3bc1",
                "68d48944c4ff64a1d0c18b84c2936ed738d896ed",
                "402e47ad4a693985560cd7bc29ca70722a9a751b19660beb267900d497984df4",
            ),
        )
        self.assertEqual(
            _native_cap_pin(canonical(list(P0_ROUTE_ADDED))),
            (
                627,
                "0dc79604003ecf389a3fa7837b2f72be0933bbd143c1713f92db37c9865bfb09",
                "bde444b84ce8461a054da01a34e9a3f4efcb6d06",
                "89a14c47dfcb89bb362ad93b1915591cbae89e5d213a0b063dadc07bed5bc6ea",
            ),
        )
        self.assertEqual(len(P0_ROUTE_BEFORE_PATHS), 694)
        self.assertEqual(len(P0_ROUTE_ADDED), 14)
        self.assertEqual(len(P0_ROUTE_MODIFIED), 10)
        for case, verdict, head, root, rows, leaves, pins, receipt_pin in P0_ROUTE_CASES:
            with self.subTest(p0_native_route=case):
                args = p0_route_fixture(case)
                self.assertEqual(args["head"], head)
                self.assertEqual(args["before"], P0_ROUTE_BEFORE_HEAD)
                self.assertEqual(
                    _native_cap_pin(canonical(args["conventional"])),
                    (
                        21133,
                        "5278cb2cf11ec50ffd60fed403919961bf2b1343f3dbfcbef22a66b37a7a443b",
                        "e4aa7b965387d7f9f2dec6b10d754f7f2417656f",
                        "1eab6202a76cc458ec7eaff730e4ecb61652fc15e1c4dcf001a5a20198b4ba3a",
                    ),
                )
                self.assertEqual(len(args["conventional"]), 331)
                for key, pin in pins.items():
                    self.assertEqual(_native_cap_pin(args[key]), pin)
                before = material.parse_rows(args["previous_tree_raw"])
                after = material.parse_rows(args["current_tree_raw"])
                self.assertEqual(
                    material.verify_tree(before, P0_ROUTE_BEFORE_ROOT),
                    {"root": P0_ROUTE_BEFORE_ROOT, "rows": 762, "directories": 69},
                )
                self.assertEqual(material.verify_tree(after, root), {"root": root, "rows": rows, "directories": 69})
                self.assertEqual(sum(row["role"] == "blob" for row in before.values()), 694)
                self.assertEqual(sum(row["role"] == "blob" for row in after.values()), leaves)
                if verdict == "PASS":
                    receipt = route.classify(**args)
                    self.assertEqual(_native_cap_pin(canonical(receipt)), receipt_pin)
                    self.assertEqual(
                        (
                            receipt["decision"],
                            receipt["changed"],
                            receipt["conventional"],
                            receipt["selected_roles"],
                            receipt["selected_tu"],
                            receipt["outside_selected"],
                        ),
                        ("PILOT", 24, 331, 12, 7, 319),
                    )
                else:
                    with self.assertRaisesRegex(route.RouteHold, "^" + verdict + "$"):
                        route.classify(**args)

        # Exact additional six OTHER shapes. Prior conventional roster was checked above.
        prior_conventional = args["conventional"]
        self.assertEqual(
            _native_cap_pin(canonical(MERKLE_ROUTE_BEFORE_PATHS)),
            (
                39534,
                "caa724d9578a1d9fb3103324a332895bacec1df12d4b1d842bb558b0f07c2711",
                "2930126bc5cc8bf8eb7d1fe80a7c80c44ee49862",
                "c53103668056c4373a1b43c4acac45b75e2a325cbd7f0225e4062e38239e921d",
            ),
        )
        self.assertEqual(
            _native_cap_pin(canonical(MERKLE_ROUTE_ADDED)),
            (
                286,
                "ccd2e03b89d2cffa94e784a9ee12701b129eae069512430bed94936fad965a8d",
                "3f5a026e12def854d2f8edddeae1ae47fd688999",
                "22a3627dc417bdba6124db6e4b54e854de234f39d4f4d4e8ae029e4cd8bb6a54",
            ),
        )
        self.assertEqual(
            (len(MERKLE_ROUTE_BEFORE_PATHS), len(MERKLE_ROUTE_ADDED), len(MERKLE_ROUTE_PINS)), (708, 6, 15)
        )
        self.assertEqual((len(MERKLE_ROUTE_CASES), len(MERKLE_ROUTE_KEYS)), (4, 7))
        for case, verdict, head, root, rows, leaves, indices, receipt_index in MERKLE_ROUTE_CASES:
            with self.subTest(merkle_native_route=case):
                args = merkle_route_fixture(case)
                self.assertEqual((args["head"], args["before"]), (head, MERKLE_ROUTE_BEFORE_HEAD))
                self.assertEqual(args["conventional"], prior_conventional)
                for key, index in zip(MERKLE_ROUTE_KEYS, indices, strict=True):
                    self.assertEqual(_native_cap_pin(args[key]), MERKLE_ROUTE_PINS[index])
                for key, tree_root, count, leaf_count in (
                    ("previous_tree_raw", MERKLE_ROUTE_BEFORE_ROOT, 776, 708),
                    ("current_tree_raw", root, rows, leaves),
                ):
                    tree = material.parse_rows(args[key])
                    self.assertEqual(
                        material.verify_tree(tree, tree_root), {"root": tree_root, "rows": count, "directories": 69}
                    )
                    self.assertEqual(sum(row["role"] == "blob" for row in tree.values()), leaf_count)
                if verdict == "PASS":
                    receipt = route.classify(**args)
                    self.assertEqual(_native_cap_pin(canonical(receipt)), MERKLE_ROUTE_PINS[receipt_index])
                    self.assertEqual((receipt["decision"], receipt["changed"]), ("PILOT", 16))
                else:
                    with self.assertRaisesRegex(route.RouteHold, "^" + verdict + "$"):
                        route.classify(**args)

        # Current 332 conventional + three OTHER additions: exact five separately frozen native witnesses.
        self.assertEqual(len(MIXED128_ROUTE_ADDED), 4)
        self.assertEqual(len(MIXED128_ROUTE_MODIFIED), 15)
        self.assertEqual(len(MIXED128_ROUTE_CASES), 5)
        for expected in MIXED128_ROUTE_CASES:
            with self.subTest(mixed128_native_route=expected["case"]):
                args = mixed128_route_fixture(expected["case"])
                self.assertEqual((args["head"], args["before"]), (expected["head"], expected["before"]))
                self.assertEqual(len(args["conventional"]), expected["conventional"])
                keys = (
                    "current_commit",
                    "previous_commit",
                    "current_tree_raw",
                    "previous_tree_raw",
                    "route_raw",
                    "material_raw",
                    "changed_raw",
                )
                for key, pin in zip(keys, expected["raw"], strict=True):
                    self.assertEqual(_native_cap_pin(args[key]), tuple(pin))
                for key, tree_root, count, leaf_count in (
                    ("previous_tree_raw", expected["beforeTree"], expected["priorRows"], expected["priorLeaves"]),
                    ("current_tree_raw", expected["tree"], expected["rows"], expected["leaves"]),
                ):
                    tree = material.parse_rows(args[key])
                    self.assertEqual(
                        material.verify_tree(tree, tree_root), {"root": tree_root, "rows": count, "directories": 69}
                    )
                    self.assertEqual(sum(row["role"] == "blob" for row in tree.values()), leaf_count)
                if expected["verdict"] == "PASS":
                    receipt = route.classify(**args)
                    self.assertEqual(_native_cap_pin(canonical(receipt)), tuple(expected["receipt"]))
                    self.assertEqual(receipt["roster"], expected["typed"])
                    self.assertEqual(
                        (
                            receipt["decision"],
                            receipt["changed"],
                            receipt["conventional"],
                            receipt["selected_roles"],
                            receipt["selected_tu"],
                            receipt["outside_selected"],
                        ),
                        ("PILOT", 19, 332, 12, 7, 320),
                    )
                else:
                    with self.assertRaisesRegex(route.RouteHold, "^" + expected["verdict"] + "$"):
                        route.classify(**args)

        # Current 333 conventional addition: exact five separately frozen native witnesses.
        self.assertEqual(len(MIXED1024_ROUTE_ADDED), 1)
        self.assertEqual(len(MIXED1024_ROUTE_MODIFIED), 16)
        self.assertEqual(len(MIXED1024_ROUTE_CASES), 5)
        for expected in MIXED1024_ROUTE_CASES:
            with self.subTest(mixed1024_native_route=expected["case"]):
                args = mixed1024_route_fixture(expected["case"])
                self.assertEqual((args["head"], args["before"]), (expected["head"], expected["before"]))
                self.assertEqual(len(args["conventional"]), expected["conventional"])
                keys = (
                    "current_commit",
                    "previous_commit",
                    "current_tree_raw",
                    "previous_tree_raw",
                    "route_raw",
                    "material_raw",
                    "changed_raw",
                )
                for key, pin in zip(keys, expected["raw"], strict=True):
                    self.assertEqual(_native_cap_pin(args[key]), tuple(pin))
                for key, tree_root, count, leaf_count in (
                    ("previous_tree_raw", expected["beforeTree"], expected["priorRows"], expected["priorLeaves"]),
                    ("current_tree_raw", expected["tree"], expected["rows"], expected["leaves"]),
                ):
                    tree = material.parse_rows(args[key])
                    self.assertEqual(
                        material.verify_tree(tree, tree_root), {"root": tree_root, "rows": count, "directories": 69}
                    )
                    self.assertEqual(sum(row["role"] == "blob" for row in tree.values()), leaf_count)
                if expected["verdict"] == "PASS":
                    receipt = route.classify(**args)
                    self.assertEqual(_native_cap_pin(canonical(receipt)), tuple(expected["receipt"]))
                    self.assertEqual(receipt["roster"], expected["typed"])
                    self.assertEqual(
                        (
                            receipt["decision"],
                            receipt["changed"],
                            receipt["conventional"],
                            receipt["selected_roles"],
                            receipt["selected_tu"],
                            receipt["outside_selected"],
                        ),
                        ("PILOT", 17, 333, 12, 7, 321),
                    )
                else:
                    with self.assertRaisesRegex(route.RouteHold, "^" + expected["verdict"] + "$"):
                        route.classify(**args)

        # Current 335 two conventional additions: exact five separately frozen native witnesses.
        self.assertEqual(len(SPARSE_DIRECT_ROUTE_ADDED), 2)
        self.assertEqual(len(SPARSE_DIRECT_ROUTE_MODIFIED), 16)
        self.assertEqual(len(SPARSE_DIRECT_ROUTE_CASES), 5)
        for expected in SPARSE_DIRECT_ROUTE_CASES:
            with self.subTest(sparse_direct_native_route=expected["case"]):
                args = sparse_direct_route_fixture(expected["case"])
                self.assertEqual((args["head"], args["before"]), (expected["head"], expected["before"]))
                self.assertEqual(len(args["conventional"]), expected["conventional"])
                keys = (
                    "current_commit",
                    "previous_commit",
                    "current_tree_raw",
                    "previous_tree_raw",
                    "route_raw",
                    "material_raw",
                    "changed_raw",
                )
                for key, pin in zip(keys, expected["raw"], strict=True):
                    self.assertEqual(_native_cap_pin(args[key]), tuple(pin))
                for key, tree_root, count, leaf_count in (
                    ("previous_tree_raw", expected["beforeTree"], expected["priorRows"], expected["priorLeaves"]),
                    ("current_tree_raw", expected["tree"], expected["rows"], expected["leaves"]),
                ):
                    tree = material.parse_rows(args[key])
                    self.assertEqual(
                        material.verify_tree(tree, tree_root), {"root": tree_root, "rows": count, "directories": 69}
                    )
                    self.assertEqual(sum(row["role"] == "blob" for row in tree.values()), leaf_count)
                if expected["verdict"] == "PASS":
                    receipt = route.classify(**args)
                    self.assertEqual(_native_cap_pin(canonical(receipt)), tuple(expected["receipt"]))
                    self.assertEqual(receipt["roster"], expected["typed"])
                    self.assertEqual(
                        (
                            receipt["decision"],
                            receipt["changed"],
                            receipt["conventional"],
                            receipt["selected_roles"],
                            receipt["selected_tu"],
                            receipt["outside_selected"],
                        ),
                        ("PILOT", 18, 335, 12, 7, 323),
                    )
                else:
                    with self.assertRaisesRegex(route.RouteHold, "^" + expected["verdict"] + "$"):
                        route.classify(**args)

        # New exact R4b OTHER role only; keep all old 335 and earlier tests above.
        self.assertEqual(len(WORKLOAD_DOC_ROUTE_MODIFIED), 6)
        self.assertEqual(len(WORKLOAD_DOC_ROUTE_CASES), 5)
        for expected in WORKLOAD_DOC_ROUTE_CASES:
            with self.subTest(workload_doc_native_route=expected["case"]):
                args = workload_doc_route_fixture(expected["case"])
                self.assertEqual((args["head"], args["before"]), (expected["head"], expected["before"]))
                self.assertEqual(len(args["conventional"]), 335)
                self.assertEqual(_native_cap_pin(canonical(args["conventional"])), WORKLOAD_DOC_ROUTE_CONVENTIONAL_PIN)
                keys = (
                    "current_commit",
                    "previous_commit",
                    "current_tree_raw",
                    "previous_tree_raw",
                    "route_raw",
                    "material_raw",
                    "changed_raw",
                )
                for key, pin in zip(keys, expected["raw"], strict=True):
                    self.assertEqual(_native_cap_pin(args[key]), tuple(pin))
                for key, tree_root, count, leaf_count in (
                    ("previous_tree_raw", expected["beforeTree"], expected["priorRows"], expected["priorLeaves"]),
                    ("current_tree_raw", expected["tree"], expected["rows"], expected["leaves"]),
                ):
                    tree = material.parse_rows(args[key])
                    self.assertEqual(
                        material.verify_tree(tree, tree_root), {"root": tree_root, "rows": count, "directories": 69}
                    )
                    self.assertEqual(sum(row["role"] == "blob" for row in tree.values()), leaf_count)
                if expected["verdict"] == "PASS":
                    receipt = route.classify(**args)
                    self.assertEqual(_native_cap_pin(canonical(receipt)), tuple(expected["receipt"]))
                    self.assertEqual(receipt["roster"], expected["typed"])
                    self.assertEqual(
                        (
                            receipt["decision"],
                            receipt["changed"],
                            receipt["conventional"],
                            receipt["selected_roles"],
                            receipt["selected_tu"],
                            receipt["outside_selected"],
                        ),
                        ("PILOT", 7, 335, 12, 7, 323),
                    )
                else:
                    with self.assertRaisesRegex(route.RouteHold, "^" + expected["verdict"] + "$"):
                        route.classify(**args)

        # Current 336 counted-header transition: preserve all earlier exact fixtures.
        self.assertEqual(len(RAW_RECOVERY_ROUTE_MODIFIED), 17)
        self.assertEqual(len(RAW_RECOVERY_ROUTE_CASES), 5)
        for expected in RAW_RECOVERY_ROUTE_CASES:
            with self.subTest(raw_recovery_native_route=expected["case"]):
                args = raw_recovery_route_fixture(expected["case"])
                self.assertEqual((args["head"], args["before"]), (expected["head"], expected["before"]))
                self.assertEqual(len(args["conventional"]), expected["conventional"])
                keys = (
                    "current_commit",
                    "previous_commit",
                    "current_tree_raw",
                    "previous_tree_raw",
                    "route_raw",
                    "material_raw",
                    "changed_raw",
                )
                for key, pin in zip(keys, expected["raw"], strict=True):
                    self.assertEqual(_native_cap_pin(args[key]), tuple(pin))
                for key, tree_root, count, leaf_count in (
                    ("previous_tree_raw", expected["beforeTree"], expected["priorRows"], expected["priorLeaves"]),
                    ("current_tree_raw", expected["tree"], expected["rows"], expected["leaves"]),
                ):
                    tree = material.parse_rows(args[key])
                    self.assertEqual(
                        material.verify_tree(tree, tree_root), {"root": tree_root, "rows": count, "directories": 69}
                    )
                    self.assertEqual(sum(row["role"] == "blob" for row in tree.values()), leaf_count)
                if expected["verdict"] == "PASS":
                    receipt = route.classify(**args)
                    self.assertEqual(_native_cap_pin(canonical(receipt)), tuple(expected["receipt"]))
                    self.assertEqual(receipt["roster"], expected["typed"])
                    self.assertEqual(
                        (
                            receipt["decision"],
                            receipt["changed"],
                            receipt["conventional"],
                            receipt["selected_roles"],
                            receipt["selected_tu"],
                            receipt["outside_selected"],
                        ),
                        ("PILOT", 18, 336, 12, 7, 324),
                    )
                else:
                    with self.assertRaisesRegex(route.RouteHold, "^" + expected["verdict"] + "$"):
                        route.classify(**args)

        # Current 337 counted-helper transition: preserve all earlier exact fixtures.
        self.assertEqual(len(SPARSE_HELPER_ROUTE_MODIFIED), 14)
        self.assertEqual(len(SPARSE_HELPER_ROUTE_CASES), 5)
        for expected in SPARSE_HELPER_ROUTE_CASES:
            with self.subTest(sparse_helper_native_route=expected["case"]):
                args = sparse_counted_helper_route_fixture(expected["case"])
                self.assertEqual((args["head"], args["before"]), (expected["head"], expected["before"]))
                self.assertEqual(len(args["conventional"]), expected["conventional"])
                keys = (
                    "current_commit",
                    "previous_commit",
                    "current_tree_raw",
                    "previous_tree_raw",
                    "route_raw",
                    "material_raw",
                    "changed_raw",
                )
                for key, pin in zip(keys, expected["raw"], strict=True):
                    self.assertEqual(_native_cap_pin(args[key]), tuple(pin))
                for key, tree_root, count, leaf_count in (
                    ("previous_tree_raw", expected["beforeTree"], expected["priorRows"], expected["priorLeaves"]),
                    ("current_tree_raw", expected["tree"], expected["rows"], expected["leaves"]),
                ):
                    tree = material.parse_rows(args[key])
                    self.assertEqual(
                        material.verify_tree(tree, tree_root), {"root": tree_root, "rows": count, "directories": 69}
                    )
                    self.assertEqual(sum(row["role"] == "blob" for row in tree.values()), leaf_count)
                if expected["verdict"] == "PASS":
                    receipt = route.classify(**args)
                    self.assertEqual(_native_cap_pin(canonical(receipt)), tuple(expected["receipt"]))
                    self.assertEqual(receipt["roster"], expected["typed"])
                    self.assertEqual(
                        (
                            receipt["decision"],
                            receipt["changed"],
                            receipt["conventional"],
                            receipt["selected_roles"],
                            receipt["selected_tu"],
                            receipt["outside_selected"],
                        ),
                        ("PILOT", 15, 337, 12, 7, 325),
                    )
                else:
                    with self.assertRaisesRegex(route.RouteHold, "^" + expected["verdict"] + "$"):
                        route.classify(**args)


# Actual-actor pure injection KATs. These bodies and native objects are
# invented independently; no checkout source content, Git process or token.
ACTOR_FROZEN = json.loads(
    r"""[{"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","8d7febaa9fa4e860c965f81dbce83b345f1bfb370abd9ae9420b611c80dcc1b0"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","9dad449aa1e1129cde3b0238586a0a6ea850785f05af594820e7ba22a2c977b2"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","e75e13fe6200e9819e75f1d7cba8d2bf0f8177b57092e17531b187c7925322bf"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","44fca58925d1b3d5148d6809373a26b9c9a6dbbd82f3e7d298aea721aadf6b17"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","9dad449aa1e1129cde3b0238586a0a6ea850785f05af594820e7ba22a2c977b2","8d7febaa9fa4e860c965f81dbce83b345f1bfb370abd9ae9420b611c80dcc1b0"]],"before":"9dad449aa1e1129cde3b0238586a0a6ea850785f05af594820e7ba22a2c977b2","beforeTree":"44fca58925d1b3d5148d6809373a26b9c9a6dbbd82f3e7d298aea721aadf6b17","decision":"NOT_SELECTED","delta":["README.md"],"edit":"README.md","event":[541,"8d3b8074568208baecc546376db440f02364eed3f62e5a2633698412e8fde8dd","30ddfc95a192846e2cd26723640c702f84a278f7415ee73833d56b62e8f2090e"],"head":"8d7febaa9fa4e860c965f81dbce83b345f1bfb370abd9ae9420b611c80dcc1b0","name":"docs-only","outputs":[[65,"d146271474f6d2fc7b4bc9c56d9e3802d2868aa990ebe044c4e77ce055b54a49","0f64366a5e82b479edae5873d47b3e4a51e238af302ea9e82ab49da6e0d74874"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[264,"9954e2298d401d0b44210988d517fb010384c1f93305141df13dca8660fb5e42","8ac57cf855f5f55ab72efb7ea61184e1367d8c4e21262b7dcd6ee8b5f6bd3a8f"],[188,"1b092e20715245ba9217f0d51f1ddfd27dc937d600fce1727cf4f134e9e6c102","77640e214aeaf89a4c18a9b3869f93b4491654e18f1cb237957e84fb723d472d"],[39262,"6869896a9e76fe803f38b93687482dcaa5b1d4e485d1a121bf494e4bb95db419","7a996638a814de616becb08822059fce130b26274550f319aabdc1428afc1c38"],[39262,"ad24bf090c991dbb8b08a3ff89cd32c65a8666c58819f5d4c8a6b752b7e36dc3","434111bba790827c3a0592d16b6e3e552f3f8fb756eb13efeaf3942721a9e858"],[10,"786036777b90bca85beb523cadc94d9b2197bf45208344304080b45cb7365df2","4ea56e8e67b5eb173e71476e94651648927682a1ef329616b5607bcacbffe578"]],"priorRows":373,"priorShape":"c1b53ec94fb16885e475f0db9683d98b5896464b259f6405e137ad8efffa44a2","route":[1958,"3dd187f706ff79180dea771bf4945eb6de54e9feb2b990b1f13cf2c11e90138b","91eaac27fd92a3193689242a1a8188764fe8afbf3b606a1c4900c7c06b076e34"],"rows":373,"shape":"c1b53ec94fb16885e475f0db9683d98b5896464b259f6405e137ad8efffa44a2","transition":false,"tree":"e75e13fe6200e9819e75f1d7cba8d2bf0f8177b57092e17531b187c7925322bf"},{"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","fa69cb053a8f9d148f4bce7d171924e53d9fba89eac4bd6b8956c493ebff3e75"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","9dad449aa1e1129cde3b0238586a0a6ea850785f05af594820e7ba22a2c977b2"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","b9472913943c4b3b2606972dc8bcc369c8a282e50124f083a338a294f55f5556"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","44fca58925d1b3d5148d6809373a26b9c9a6dbbd82f3e7d298aea721aadf6b17"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","9dad449aa1e1129cde3b0238586a0a6ea850785f05af594820e7ba22a2c977b2","fa69cb053a8f9d148f4bce7d171924e53d9fba89eac4bd6b8956c493ebff3e75"]],"before":"9dad449aa1e1129cde3b0238586a0a6ea850785f05af594820e7ba22a2c977b2","beforeTree":"44fca58925d1b3d5148d6809373a26b9c9a6dbbd82f3e7d298aea721aadf6b17","decision":"PILOT","delta":["research/adaptive_page/adaptive_page.hpp"],"edit":"research/adaptive_page/adaptive_page.hpp","event":[541,"7d1a8a01f1010f3006db43e9b149fda5dfdedef2d57be855a7e674e522d15b80","a85f74f3a60ec9b2a542620fec9d93f31ccd65ee6dabeec8e150b40d136358a3"],"head":"fa69cb053a8f9d148f4bce7d171924e53d9fba89eac4bd6b8956c493ebff3e75","name":"selected","outputs":[[65,"6482a4a0c14e702f71a09e496fe0311d2da44ce423867995ceed843ce0a6ad16","bec6f8ec5dcda6445b6c2e070bc89a346feb5b8566c3dc3a5102cdb41a4ebcbf"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[263,"4e9843671fdb2d4980373436aa612429d179449e4e3d53e1295c92c59f82d107","d9e59958c392c62485a45c0aec6a8d667aa3bd3ae6ef8b460d1a18a0b8ceaa22"],[188,"1b092e20715245ba9217f0d51f1ddfd27dc937d600fce1727cf4f134e9e6c102","77640e214aeaf89a4c18a9b3869f93b4491654e18f1cb237957e84fb723d472d"],[39262,"8c99178c363b748ffe41fcd330589d6d28131b61cfa3c806f1e28a17fdec1d15","57723e3a1d334e2dc77f66c11b13b700bd4f7e26dd9af364f29e55b9f4ec3efe"],[39262,"ad24bf090c991dbb8b08a3ff89cd32c65a8666c58819f5d4c8a6b752b7e36dc3","434111bba790827c3a0592d16b6e3e552f3f8fb756eb13efeaf3942721a9e858"],[41,"80357d39cd3f721b77d088324fce1ea8525da2a5d639790a52386da0de23e24a","698ebad2c1d8904c88f1a6cca30e62723cfc9536650c865dcf57b8f146b057c2"]],"priorRows":373,"priorShape":"c1b53ec94fb16885e475f0db9683d98b5896464b259f6405e137ad8efffa44a2","route":[1958,"3dd187f706ff79180dea771bf4945eb6de54e9feb2b990b1f13cf2c11e90138b","91eaac27fd92a3193689242a1a8188764fe8afbf3b606a1c4900c7c06b076e34"],"rows":373,"shape":"c1b53ec94fb16885e475f0db9683d98b5896464b259f6405e137ad8efffa44a2","transition":false,"tree":"b9472913943c4b3b2606972dc8bcc369c8a282e50124f083a338a294f55f5556"},{"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","a15b55c6bd5c8534a0611a8ac00ef9d3327525b8ee1479d7b46f17a232430df1"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","9dad449aa1e1129cde3b0238586a0a6ea850785f05af594820e7ba22a2c977b2"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","dd7cbcc67019bbec9a73d650c1c2aa071496e2265db7babf1c9a7de0601ee399"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","44fca58925d1b3d5148d6809373a26b9c9a6dbbd82f3e7d298aea721aadf6b17"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","9dad449aa1e1129cde3b0238586a0a6ea850785f05af594820e7ba22a2c977b2","a15b55c6bd5c8534a0611a8ac00ef9d3327525b8ee1479d7b46f17a232430df1"]],"before":"9dad449aa1e1129cde3b0238586a0a6ea850785f05af594820e7ba22a2c977b2","beforeTree":"44fca58925d1b3d5148d6809373a26b9c9a6dbbd82f3e7d298aea721aadf6b17","decision":"PILOT","delta":["research/invented/t000.cpp"],"edit":"research/invented/t000.cpp","event":[541,"5caa1373d5f3a91d4eb95cfd4b72edef8bd8ff143027b0d4bbe6460706acfec0","176fef4183ce5416f97ff63879b71d12931aeae6e28673ae381e48839db830a5"],"head":"a15b55c6bd5c8534a0611a8ac00ef9d3327525b8ee1479d7b46f17a232430df1","name":"outside","outputs":[[65,"ec320e6b727f1afdaa219f988931eb83a33ee6b666ee7047e62f8dbaa54ce2d3","b3f14a11d2928a62b31bb04cb63fbb2492132627fc722024181f7678a76c4f4f"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[262,"157447c19daf0b27db9f8fea78ee5ffe5b5364d00218b24981f8a5d47ce7b2fb","61a9d975e9b5706a9850d1a2e38ae7ba8ea7eaa254ddca8d81abcb249cf83e7f"],[188,"1b092e20715245ba9217f0d51f1ddfd27dc937d600fce1727cf4f134e9e6c102","77640e214aeaf89a4c18a9b3869f93b4491654e18f1cb237957e84fb723d472d"],[39262,"3362fdd6cec822874ea2a450ea97e7b66489a0538cc2736c54e370ed88af3b15","0322751cc9679f3e14f5ada72e1d82d72b077a7bb8ad5d1fa733bf3cdcaf87c3"],[39262,"ad24bf090c991dbb8b08a3ff89cd32c65a8666c58819f5d4c8a6b752b7e36dc3","434111bba790827c3a0592d16b6e3e552f3f8fb756eb13efeaf3942721a9e858"],[27,"e21ce3a4607a9288006de2a690a22b3b8e2a65c643f81cca7e94a12d495469f2","b5fb9d088314d23ea935258ca2f70e19a432b2e6c79448de1569e75c3c279513"]],"priorRows":373,"priorShape":"c1b53ec94fb16885e475f0db9683d98b5896464b259f6405e137ad8efffa44a2","route":[1958,"3dd187f706ff79180dea771bf4945eb6de54e9feb2b990b1f13cf2c11e90138b","91eaac27fd92a3193689242a1a8188764fe8afbf3b606a1c4900c7c06b076e34"],"rows":373,"shape":"c1b53ec94fb16885e475f0db9683d98b5896464b259f6405e137ad8efffa44a2","transition":false,"tree":"dd7cbcc67019bbec9a73d650c1c2aa071496e2265db7babf1c9a7de0601ee399"},{"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","76502e5998cb80d2922335fe1cb1ba31c2ce0380162b1faedddefd085b9d6367"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","9dad449aa1e1129cde3b0238586a0a6ea850785f05af594820e7ba22a2c977b2"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","0cc88ed0e27125969535a36b6a152d1cfe3104547c517526751e90e9d492d91b"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","44fca58925d1b3d5148d6809373a26b9c9a6dbbd82f3e7d298aea721aadf6b17"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","9dad449aa1e1129cde3b0238586a0a6ea850785f05af594820e7ba22a2c977b2","76502e5998cb80d2922335fe1cb1ba31c2ce0380162b1faedddefd085b9d6367"]],"before":"9dad449aa1e1129cde3b0238586a0a6ea850785f05af594820e7ba22a2c977b2","beforeTree":"44fca58925d1b3d5148d6809373a26b9c9a6dbbd82f3e7d298aea721aadf6b17","decision":"PILOT","delta":["fixture-new.txt","tools/ci/clang_ram_automatic_route_policy.json"],"edit":"fixture-new.txt","event":[541,"8efd38bc9fd3e7dd8ce0df8175ac494343b58df6f5b53a537cba23ca2ac7781b","3dd3e47b83c11d00167b151a49d5346c78647bf95623befbcae4fb1910086c91"],"head":"76502e5998cb80d2922335fe1cb1ba31c2ce0380162b1faedddefd085b9d6367","name":"shape-add","outputs":[[65,"2f618ad6092bbc016be9484349587b78db46cc62b8eaf4eda36167bd41a98056","d6d725aa0656033c5ce506f3072e06ae31e3f97a2801cc224d8ed52a69e87bb4"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[264,"4bbf5929aef3ae3c3672a45e7df83ea022d24fec899020b5ffba411b05b0614e","393f510faa229c22ae8dcf877b36a80180e561aaae9ae0d5f33f8ac2d204260f"],[188,"1b092e20715245ba9217f0d51f1ddfd27dc937d600fce1727cf4f134e9e6c102","77640e214aeaf89a4c18a9b3869f93b4491654e18f1cb237957e84fb723d472d"],[39355,"e41ab4cfdddb250d71827d2a3a63c92ca060e3ededa7ad61c839433468644363","999198de435f7bd06382fd994eb45ab7ce0a311b1e075026a77b49240ec7e0ce"],[39262,"ad24bf090c991dbb8b08a3ff89cd32c65a8666c58819f5d4c8a6b752b7e36dc3","434111bba790827c3a0592d16b6e3e552f3f8fb756eb13efeaf3942721a9e858"],[63,"96e9ed78aeeffef6e03112ebda90b05a552bf3890e6f7e9de7da698d1f128bc4","cd9a8394c365ebe1e10c1db54a86a2eb833c992ec21b6bdce3c1def0ef8d174b"]],"priorRows":373,"priorShape":"c1b53ec94fb16885e475f0db9683d98b5896464b259f6405e137ad8efffa44a2","route":[2175,"587c1161e0c75b96594eea033ee44733241ee8e398a759cdb2ff081f47f969e6","487868274b2cc5bb2558e9bb905ecb69e220139d7443691e369856a7fda74959"],"rows":374,"shape":"ccd1fdb18a27eae1d9f762c786945c3015c674ef79bb63ff2168d15f8c6d927d","transition":true,"tree":"0cc88ed0e27125969535a36b6a152d1cfe3104547c517526751e90e9d492d91b"}]"""
)
ACTOR_MATERIAL_FIXED = json.loads(
    '{"schema":"FLITZ_RAM_CLANG_DIRECT_ENROLLMENT_R2","git_object_format":"sha256","basis":["'
    '-std=c++20","-Wall","-Wextra","-Wpedantic","-Werror","-O2"],"reference":{"head":"1111111'
    '111111111111111111111111111111111111111111111111111111111","tree":"222222222222222222222'
    '2222222222222222222222222222222222222222222","existing_cpu_run":1,"existing_cpu_job":2,"'
    'existing_cpu_head":"3333333333333333333333333333333333333333333333333333333333333333"},"'
    'scope":"Invented source-only complete material policy","direct_roles":[{"source":"resear'
    'ch/adaptive_page/adaptive_page_contract.cpp","local_dependencies":["research/adaptive_pa'
    'ge/adaptive_page_contract.cpp","research/adaptive_page/adaptive_page.hpp"]},{"source":"r'
    'esearch/adaptive_page/gpu_compact_predecessor_contract.cpp","local_dependencies":["resea'
    'rch/adaptive_page/gpu_compact_predecessor_contract.cpp","research/adaptive_page/gpu_comp'
    'act_predecessor.hpp","research/adaptive_page/owned_adaptive_page.hpp","research/adaptive'
    '_page/adaptive_page.hpp"]},{"source":"research/adaptive_page/link_peer.cpp","local_depen'
    'dencies":["research/adaptive_page/link_peer.cpp","research/adaptive_page/adaptive_page.h'
    'pp"]},{"source":"research/adaptive_page/owned_adaptive_anchor_pool_contract.cpp","local_'
    'dependencies":["research/adaptive_page/owned_adaptive_anchor_pool_contract.cpp","researc'
    'h/adaptive_page/owned_adaptive_page.hpp","research/adaptive_page/adaptive_page.hpp"]},{"'
    'source":"research/adaptive_page/owned_adaptive_arena_contract.cpp","local_dependencies":'
    '["research/adaptive_page/owned_adaptive_arena_contract.cpp","research/adaptive_page/owne'
    'd_adaptive_arena.hpp","research/adaptive_page/owned_adaptive_buffer.hpp","research/adapt'
    'ive_page/owned_adaptive_page.hpp","research/adaptive_page/adaptive_page.hpp"]},{"source"'
    ':"research/adaptive_page/owned_adaptive_buffer_contract.cpp","local_dependencies":["rese'
    'arch/adaptive_page/owned_adaptive_buffer_contract.cpp","research/adaptive_page/owned_ada'
    'ptive_buffer.hpp","research/adaptive_page/owned_adaptive_page.hpp","research/adaptive_pa'
    'ge/adaptive_page.hpp"]},{"source":"research/adaptive_page/owned_adaptive_page_contract.c'
    'pp","local_dependencies":["research/adaptive_page/owned_adaptive_page_contract.cpp","res'
    'earch/adaptive_page/owned_adaptive_page.hpp","research/adaptive_page/adaptive_page.hpp"]'
    "}]}"
)
ACTOR_FAULTS = json.loads(
    r"""[["event-forced",0],["event-head-contradiction",0],["context-head-before-equal",0],["material-policy-count-minus-one",0],["route-policy-omits-host-gate",0],["git-sha-non-hex",0],["head-raw-other-valid-native",1],["format-sha1",2],["current-commit-body-appended",3],["current-native-parent-other",3],["previous-commit-body-appended",4],["current-tree-mode-mutated",5],["current-material-policy-valid-unrelated-native",5],["current-route-policy-valid-unrelated-native",5],["current-unenrolled-conventional-leaf",5],["previous-tree-mode-mutated",6],["diff-omitted",7],["diff-extra",7],["natural-nonzero",2],["owner-unknown",3],["argv-other",4],["stderr-nonempty",5],["stdout-sha-mismatch-ordinal-1",1],["stdout-sha-mismatch-ordinal-2",2],["stdout-sha-mismatch-ordinal-3",3],["stdout-sha-mismatch-ordinal-4",4],["stdout-sha-mismatch-ordinal-5",5],["stdout-sha-mismatch-ordinal-6",6],["stdout-sha-mismatch-ordinal-7",7]]"""
)
ACTOR_CAPS = (128, 32, 1048576, 1048576, 524288, 524288, 16384)
ACTOR_LABELS = ("head", "format", "current-commit", "previous-commit", "current-tree", "previous-tree", "changed")
ACTOR_PREFIX = (
    "/usr/bin/git",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "protocol.allow=never",
    "--no-replace-objects",
    "--no-optional-locks",
)


def actor_pin(raw):
    return [len(raw), hashlib.sha256(raw).hexdigest(), blob(b"blob", raw)]


def actor_fixture(case, fault=""):
    import copy

    others = (
        [f"research/invented/t{i:03d}.cpp" for i in range(148)]
        + [f"research/invented/h{i:03d}.hpp" for i in range(173)]
        + [f"research/invented/s{i}.hlsl" for i in range(4)]
    )
    conventional = sorted(set(route.SELECTED).union(others))
    names = sorted(set(conventional).union(route.GATE_INPUTS, route.DOC_ONLY))
    policy = copy.deepcopy(ACTOR_MATERIAL_FIXED)
    policy["conventional"] = [
        {
            "path": name,
            "mode": "100644",
            "kind": "CXX_TU" if name.endswith(".cpp") else "CXX_HEADER" if name.endswith(".hpp") else "HLSL",
            "disposition": "SELECTED_DIRECT" if name in route.SELECTED else "UNASSESSED",
        }
        for name in conventional
    ]
    material_raw = canonical(policy)
    previous = {name: ("fixture:" + name + "\n").encode() for name in names}
    previous[route.MATERIAL] = material_raw
    previous[route.POLICY] = canonical(policy_for(previous))
    current = dict(previous)
    current[case["edit"]] = ("edited:" + case["edit"] + "\n").encode()
    shape_changed = case["transition"]
    if fault == "current-unenrolled-conventional-leaf":
        current["research/invented/extra.cpp"] = b"edited:research/invented/extra.cpp\n"
        shape_changed = True
    if shape_changed:
        current[route.POLICY] = canonical(policy_for(current, previous))
    before_tree, before_rows = invented_tree(previous)
    prior_commit = commit(before_tree, marker="fixture-prior")
    before = blob(b"commit", prior_commit)
    tree, rows = invented_tree(current)
    parent = "4" * 64 if fault == "current-native-parent-other" else before
    current_commit = commit(tree, [parent], "fixture-" + case["name"])
    head = blob(b"commit", current_commit)
    changed = sorted(name for name in set(previous) | set(current) if previous.get(name) != current.get(name))
    event_data = event()
    event_data["after"], event_data["before"] = head, before
    event_data["commits"] = [{"id": head, "distinct": True}]
    event_data["head_commit"] = {"id": head, "distinct": True}
    env = environment()
    env.update(
        GITHUB_SHA=head,
        GITHUB_WORKFLOW_SHA=head,
        EXPECTED_HEAD=head,
        FLITZ_AUTO_EXPECTED_BEFORE=before,
        GITHUB_RUN_ID="7",
    )
    outputs = [
        (head + "\n").encode(),
        b"sha256\n",
        current_commit,
        prior_commit,
        rows,
        before_rows,
        ("\0".join(changed) + "\0").encode(),
    ]
    argv = [
        ACTOR_PREFIX + args
        for args in (
            ("rev-parse", "--verify", "HEAD"),
            ("rev-parse", "--show-object-format=storage"),
            ("cat-file", "commit", head),
            ("cat-file", "commit", before),
            ("ls-tree", "-r", "-t", "-z", "--full-tree", tree),
            ("ls-tree", "-r", "-t", "-z", "--full-tree", before_tree),
            (
                "diff-tree",
                "--no-commit-id",
                "--name-only",
                "-z",
                "-r",
                "--no-renames",
                "--no-ext-diff",
                "--no-textconv",
                before,
                head,
            ),
        )
    ]
    route_raw = current[route.POLICY]
    git_sha = "e" * 64
    if fault == "event-forced":
        event_data["forced"] = True
    elif fault == "event-head-contradiction":
        event_data["after"] = "4" * 64
    elif fault == "context-head-before-equal":
        env["FLITZ_AUTO_EXPECTED_BEFORE"] = head
    elif fault == "material-policy-count-minus-one":
        policy["conventional"].pop()
        material_raw = canonical(policy)
    elif fault == "route-policy-omits-host-gate":
        modified = json.loads(route_raw)
        modified["gate_inputs"].remove("tools/ci/clang_ram_automatic_host.py")
        route_raw = canonical(modified)
    elif fault == "git-sha-non-hex":
        git_sha = "g" * 64
    elif fault == "head-raw-other-valid-native":
        outputs[0] = (before + "\n").encode()
    elif fault == "format-sha1":
        outputs[1] = b"sha1\n"
    elif fault == "current-commit-body-appended":
        outputs[2] += b"x"
    elif fault == "previous-commit-body-appended":
        outputs[3] += b"x"
    elif fault == "current-tree-mode-mutated":
        outputs[4] = outputs[4].replace(b"100644 blob", b"100755 blob", 1)
    elif fault == "current-material-policy-valid-unrelated-native":
        policy["reference"]["existing_cpu_run"] = 3
        material_raw = canonical(policy)
    elif fault == "current-route-policy-valid-unrelated-native":
        modified = json.loads(route_raw)
        modified["transition"] = {
            "before_shape_sha256": "4" * 64,
            "current_shape_sha256": modified["current_shape_sha256"],
            "added": ["fixture-other.txt"],
            "removed": [],
        }
        route_raw = canonical(modified)
    elif fault == "previous-tree-mode-mutated":
        outputs[5] = outputs[5].replace(b"100644 blob", b"100755 blob", 1)
    elif fault == "diff-omitted":
        outputs[6] = b""
    elif fault == "diff-extra":
        outputs[6] += b"private-extra.txt\0"
    elif fault == "second-event-extra":
        event_data["invented_extra"] = 1
    elif fault == "second-git-sha":
        git_sha = "f" * 64
    return {
        "env": env,
        "event": canonical(event_data),
        "route": route_raw,
        "material": material_raw,
        "git": git_sha,
        "outputs": outputs,
        "argv": argv,
        "head": head,
        "before": before,
        "tree": tree,
        "beforeTree": before_tree,
        "shape": shape(current),
        "priorShape": shape(previous),
        "delta": changed,
        "rows": rows.count(b"\0"),
        "priorRows": before_rows.count(b"\0"),
    }


def actor_row(argv, raw, err=b""):
    return {
        "schema": "FLITZ_RAM_AUTOMATIC_KNOWN_DIRECT_R0",
        "argv": list(argv),
        "rc": 0,
        "reason": "natural",
        "retired": True,
        "direct_owner": {"pidfdObservation": True, "knownDirectClose": True, "descendants": "UNASSESSED"},
        "stdout": {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
        "stderr": {"bytes": len(err), "sha256": hashlib.sha256(err).hexdigest()},
    }


class AutomaticActorTransportTests(unittest.TestCase):
    def invoke(self, case, calls, fault=""):
        from tools.ci import clang_known_calibration as calibration

        args = actor_fixture(case, fault)

        def fake(label, argv, cap):
            i = len(calls)
            self.assertLess(i, 7)
            self.assertEqual((label, tuple(argv), cap), (ACTOR_LABELS[i], args["argv"][i], ACTOR_CAPS[i]))
            calls.append(label)
            raw = args["outputs"][i]
            err = b"x" if fault == "stderr-nonempty" and i == 4 else b""
            row = actor_row(argv, raw, err)
            if fault == "natural-nonzero" and i == 1:
                row["rc"] = 7
            elif fault == "owner-unknown" and i == 2:
                row["direct_owner"]["knownDirectClose"] = False
            elif fault == "argv-other" and i == 3:
                row["argv"][0] = "/fixture/other"
            elif fault == f"stdout-sha-mismatch-ordinal-{i + 1}":
                row["stdout"]["sha256"] = "0" * 64
            return row, raw, err

        return calibration.automatic_route_join(
            args["env"], args["event"], args["route"], args["material"], args["git"], route, material, fake
        )

    def test_exact_route337_four_frozen_native_transports(self):
        for case in ACTOR_FROZEN:
            with self.subTest(case=case["name"]):
                args = actor_fixture(case)
                for key in (
                    "head",
                    "before",
                    "tree",
                    "beforeTree",
                    "shape",
                    "priorShape",
                    "delta",
                    "rows",
                    "priorRows",
                ):
                    self.assertEqual(args[key], case[key])
                self.assertEqual(actor_pin(args["event"]), case["event"])
                self.assertEqual(actor_pin(args["route"]), case["route"])
                self.assertEqual(
                    actor_pin(args["material"]),
                    [
                        36051,
                        "2a467a7ba5666b7f05e4b4dc930775b7f860e4a6be1db040646ccc35f894b9fd",
                        "569c34febcd93015e440cb9099947dd6c2b17e4a1d489f806f673bcbc7b86c62",
                    ],
                )
                self.assertEqual([actor_pin(raw) for raw in args["outputs"]], case["outputs"])
                self.assertEqual([list(argv) for argv in args["argv"]], case["argv"])
                calls = []
                result = self.invoke(case, calls)
                self.assertEqual(calls, list(ACTOR_LABELS))
                self.assertEqual(result["result"]["decision"], case["decision"])
                self.assertEqual((result["result"]["conventional"], result["result"]["outside_selected"]), (337, 325))
                self.assertEqual(len(result["commands"]), 7)

    def test_exact_29_prefix_refusals(self):
        from tools.ci import clang_known_calibration as calibration

        case = ACTOR_FROZEN[1]
        for fault, count in ACTOR_FAULTS:
            with self.subTest(fault=fault):
                calls = []
                with self.assertRaises((calibration.CalibrationHold, route.RouteHold, material.MaterialHold)):
                    self.invoke(case, calls, fault)
                self.assertEqual(calls, list(ACTOR_LABELS[:count]))
        self.assertEqual(sum(row[1] for row in ACTOR_FAULTS), 95)

    def test_exact_repeat_receipt_not_stitched(self):
        case = ACTOR_FROZEN[1]
        for fault, equal in (("", True), ("second-event-extra", False), ("second-git-sha", False)):
            one, two = [], []
            previous = self.invoke(case, one)
            current = self.invoke(case, two, fault)
            self.assertEqual(previous == current, equal)
            self.assertEqual(len(one) + len(two), 14)

    def test_auto_material_and_capture_before_append(self):
        import copy

        from tools.ci import clang_known_calibration as calibration
        from tools.ci import clang_l0_dependency_report as dep
        from tools.ci import clang_ram_automatic_scoped_sarif as projector
        from tools.ci import clang_ram_direct_analyzer as actor
        from tools.ci.test_clang_ram_automatic_scoped_sarif import fixture as project_fixture

        class Phase:
            def __init__(self):
                self.calls = []

            def execute(self, label, argv, env, data, cap, timeout):
                self.calls.append((label, argv, env, data, cap, timeout))
                raw = b"invented material"
                return actor_row(argv, raw), raw, b""

        phase = Phase()
        env = {"PATH": "/usr/bin:/bin"}
        for args, data in (
            (("check-attr", "-z", "--stdin", "text"), b"name\0"),
            (("cat-file", "blob", "a" * 64), None),
        ):
            raw = actor.automatic_material_read(phase, env, args, 128 * 1024, data, calibration)
            self.assertEqual(raw, b"invented material")
            self.assertEqual(phase.calls[-1], ("material-git", ACTOR_PREFIX + args, env, data, 128 * 1024, 20))
        unit = project_fixture()["units"][0]
        capture = []
        used = actor.append_automatic_capture(capture, 0, unit, projector, dep)
        self.assertIs(capture[0], unit)
        self.assertEqual(used, projector.charge_unit(0, unit, dep))
        for bad, charged in ((unit, used), (copy.deepcopy(unit), projector.MAX_RETAINED_RAW - 1)):
            before = list(capture)
            if bad is not unit:
                bad["plan"]["ordinal"] = 1
            with self.assertRaises(ValueError):
                actor.append_automatic_capture(capture, charged, bad, projector, dep)
            self.assertEqual(capture, before)
        for key in ("reobserved_occurrences", "reobserved_textminimal", "report_identity"):
            bad = copy.deepcopy(unit)
            bad[key] = None
            before = []
            with self.assertRaises(ValueError):
                actor.append_automatic_capture(before, 0, bad, projector, dep)
            self.assertEqual(before, [])
        complete = []
        total = 0
        for row in project_fixture()["units"]:
            total = actor.append_automatic_capture(complete, total, row, projector, dep)
        with self.assertRaises(ValueError):
            actor.append_automatic_capture(complete, total, unit, projector, dep)
        self.assertEqual(len(complete), 7)

    def test_command_file_and_token_literals(self):
        from tools.ci import clang_known_calibration as calibration

        category = "flitz-clang-auto-v1-" + "a" * 52
        for key, value in (("selection", "continue"), ("selection", "skip"), ("category", category)):
            self.assertEqual(calibration.automatic_output_payload(key, value), (key + "=" + value + "\n").encode())
        for key, value in (
            ("selection", "PILOT"),
            ("selection", "continue\ncategory=evil"),
            ("selection", ""),
            ("other", "continue"),
            ("category", "flitz-clang-auto-v1-" + "A" * 52),
            ("category", category[:-1]),
            ("category", category + "a"),
            ("category", "flitz-clang-auto-v1-" + "0" * 52),
            ("category", category + "\n"),
            ("selection", True),
        ):
            with self.assertRaises(calibration.CalibrationHold):
                calibration.automatic_output_payload(key, value)
        env = {"FLITZ_RAM_AUTOMATIC_SCOPE": "RAM_DIRECT7_V1"}
        self.assertEqual(calibration.automatic_token_admission(env, "invented_token"), "invented_token")
        for token in (None, "", "a\n", "é", True, "x" * 4097):
            with self.assertRaises(calibration.CalibrationHold):
                calibration.automatic_token_admission(env, token)
        for other in ({"GH_TOKEN": "invented"}, {"GITHUB_TOKEN": "invented"}, {"FLITZ_RAM_AUTOMATIC_SCOPE": "other"}):
            with self.assertRaises(calibration.CalibrationHold):
                calibration.automatic_token_admission(dict(env, **other), "invented_token")

    def test_own_disposable_actor_disposition_only(self):
        from tools.ci import clang_known_calibration as calibration

        rows = (
            (True, False, "RETURN"),
            (False, False, "NORMAL_HOLD"),
            (False, True, "OWN_DISPOSABLE_HOLD"),
            (False, True, "OWN_DISPOSABLE_HOLD"),
            (False, False, "NORMAL_HOLD"),
            (False, True, "OWN_DISPOSABLE_HOLD"),
            (False, True, "OWN_DISPOSABLE_HOLD"),
        )
        for ok, retained, expected in rows:
            self.assertEqual(calibration.automatic_disposition(ok, retained), expected)


# Additional frozen automatic capture pre-read controls. All path metadata,
# descriptor observations and body attempts below are invented mocks.
class AutomaticPreReadTests(unittest.TestCase):
    def test_whole_capture_authority_before_any_body(self):
        import stat
        from pathlib import Path
        from types import SimpleNamespace
        from unittest import mock

        from tools.ci import clang_l0_dependency_report as dep
        from tools.ci import clang_ram_direct_analyzer as actor

        project_root = "/fixture/project"
        llvm_root = "/fixture/llvm"
        source = project_root + "/source.cpp"
        llvm_file = llvm_root + "/include/fixture.hpp"
        system = "/usr/include/flitz-invented-fixture.hpp"
        label = "flitz_clang_unit_0000"
        bodies = {source: b"abc", llvm_file: b"xy", system: b"z"}

        def info(size, inode, *, uid=1000, mode=stat.S_IFREG | 0o444):
            return SimpleNamespace(
                st_dev=1,
                st_ino=inode,
                st_size=size,
                st_mode=mode,
                st_nlink=1,
                st_uid=uid,
                st_gid=uid,
                st_mtime_ns=1,
                st_ctime_ns=2,
            )

        cases = (
            ("foreign-after-valid", "source.cpp /fixture/foreign/bad.hpp"),
            ("near-project-prefix-after-valid", "source.cpp /fixture/project-near/bad.hpp"),
            ("project-missing-pin-after-valid", "source.cpp /fixture/project/missing.hpp"),
            ("llvm-missing-pin-after-valid", "source.cpp /fixture/llvm/missing.hpp"),
            ("project-wrong-extent", "source.cpp /fixture/project/size.hpp"),
            ("llvm-wrong-extent", "source.cpp " + llvm_file),
            ("system-near-prefix", "source.cpp /usr/include-near/bad.hpp"),
            ("system-nonroot", "source.cpp " + system),
            ("system-mode-writable", "source.cpp " + system),
            ("system-effective-write", "source.cpp " + system),
            ("system-special", "source.cpp " + system),
            ("missing-source", llvm_file),
            ("unstable-requested-alias", "source.cpp source.cpp"),
            ("aggregate-plus-one", "source.cpp " + " ".join("large" + str(i) + ".hpp" for i in range(8))),
            ("root-overlap", "source.cpp"),
            ("positive-three-exact", "source.cpp ./source.cpp " + llvm_file + " " + system),
        )
        self.assertEqual(len(cases), 16)
        for case, tokens in cases:
            with self.subTest(case=case):
                roots = {"project": project_root, "llvm": llvm_root}
                project = {"source.cpp": actor.identity(b"abc"), "size.hpp": actor.identity(b"x")}
                llvm = {"include/fixture.hpp": actor.identity(b"xy")}
                facts = {
                    source: info(3, 10),
                    llvm_file: info(2, 11),
                    project_root + "/size.hpp": info(2, 12),
                    system: info(1, 13, uid=0),
                }
                if case == "llvm-wrong-extent":
                    facts[llvm_file] = info(3, 11)
                elif case == "system-nonroot":
                    facts[system] = info(1, 13, uid=1000)
                elif case == "system-mode-writable":
                    facts[system] = info(1, 13, uid=0, mode=stat.S_IFREG | 0o666)
                elif case == "system-special":
                    facts[system] = info(1, 13, uid=0, mode=stat.S_IFIFO | 0o444)
                elif case == "aggregate-plus-one":
                    for i in range(8):
                        name = "large" + str(i) + ".hpp"
                        project[name] = {"bytes": 16 * actor.MIB, "sha256": "a" * 64}
                        facts[project_root + "/" + name] = info(16 * actor.MIB, 20 + i)
                elif case == "root-overlap":
                    roots["project"] = "/usr/include/flitz-invented"

                source_resolves = [0]
                reads = []

                def resolve(path, *, strict=False, case=case, source_resolves=source_resolves):
                    self.assertIs(strict, True)
                    if str(path) == source:
                        source_resolves[0] += 1
                        if case == "unstable-requested-alias" and source_resolves[0] == 2:
                            return Path(llvm_file)
                    return path

                def lstat(path, facts=facts):
                    self.assertIn(str(path), facts)
                    return facts[str(path)]

                def access(path, mode, case=case):
                    self.assertEqual(mode, actor.os.W_OK)
                    return case == "system-effective-write" and str(path) == system

                def read(path, cap, *, single=True, expected_mark=None, reads=reads, facts=facts):
                    # An unexpected body access is observable even if the
                    # candidate would later reject an unqualified dependency.
                    reads.append((str(path), cap, single, expected_mark))
                    self.assertIn(str(path), bodies)
                    return bodies[str(path)], actor.stamp(facts[str(path)])

                raw = (label + ": " + tokens + "\n").encode("ascii")
                unit = {"source": source, "directory": project_root, "ordinal": 0}
                with (
                    mock.patch.object(actor.Path, "resolve", autospec=True, side_effect=resolve),
                    mock.patch.object(actor.Path, "lstat", autospec=True, side_effect=lstat),
                    mock.patch.object(actor.os, "access", side_effect=access),
                    mock.patch.object(actor, "read_role", side_effect=read),
                ):
                    if case != "positive-three-exact":
                        with self.assertRaises(ValueError):
                            actor.compiler_dependency(raw, label, unit, roots, project, llvm, dep, capture=True)
                        self.assertEqual(reads, [])
                    else:
                        receipt, actual, occurrences = actor.compiler_dependency(
                            raw, label, unit, roots, project, llvm, dep, capture=True
                        )
                        self.assertEqual(
                            reads,
                            [
                                (name, len(bodies[name]), False, actor.stamp(facts[name]))
                                for name in (source, llvm_file, system)
                            ],
                        )
                        self.assertEqual(actual, bodies)
                        self.assertEqual(
                            (receipt["occurrences"], receipt["unique_requested"], receipt["unique_physical"]), (4, 4, 3)
                        )
                        self.assertEqual(
                            [o["token"] for o in occurrences], ["source.cpp", "./source.cpp", llvm_file, system]
                        )
                        self.assertEqual([o["resolved"] for o in occurrences], [source, source, llvm_file, system])
                        self.assertEqual(
                            [o["requested"] for o in occurrences],
                            [source, project_root + "/./source.cpp", llvm_file, system],
                        )

    def test_expected_mark_rejects_before_body_or_foreign_open(self):
        import stat
        from pathlib import Path
        from types import SimpleNamespace
        from unittest import mock

        from tools.ci import clang_ram_direct_analyzer as actor

        path = Path("/fixture/project/source.cpp")
        facts = SimpleNamespace(
            st_dev=1,
            st_ino=10,
            st_size=3,
            st_mode=stat.S_IFREG | 0o444,
            st_nlink=1,
            st_uid=1000,
            st_gid=1000,
            st_mtime_ns=1,
            st_ctime_ns=2,
        )
        drift = SimpleNamespace(**{**vars(facts), "st_ino": 11})
        expected = actor.stamp(facts)
        for held_drift in (False, True):
            with self.subTest(held_drift=held_drift):
                stream = mock.MagicMock()
                stream.__enter__.return_value = stream
                stream.__exit__.return_value = False
                stream.fileno.return_value = 17
                with (
                    mock.patch.object(actor.Path, "resolve", autospec=True, side_effect=lambda p, *, strict=False: p),
                    mock.patch.object(actor.Path, "is_symlink", autospec=True, return_value=False),
                    mock.patch.object(actor.Path, "lstat", autospec=True, return_value=facts if held_drift else drift),
                    mock.patch.object(actor.os, "open", return_value=17) as opener,
                    mock.patch.object(actor.os, "fdopen", return_value=stream) as wrapper,
                    mock.patch.object(actor.os, "fstat", return_value=drift) as held,
                ):
                    with self.assertRaises(ValueError):
                        actor.read_role(path, 3, single=False, expected_mark=expected)
                    self.assertEqual(opener.call_count, int(held_drift))
                    self.assertEqual(wrapper.call_count, int(held_drift))
                    self.assertEqual(held.call_count, int(held_drift))
                    stream.read.assert_not_called()

    def test_automatic_stock_git_special_modes_no_launch(self):
        import stat
        from pathlib import Path
        from types import SimpleNamespace
        from unittest import mock

        from tools.ci import clang_known_calibration as calibration

        workspace = Path("/fixture/workspace")
        temporary = Path("/fixture/temp")
        event = temporary / "event.json"
        git = Path("/usr/bin/git")
        route_body, material_body, event_body = b"invented-route", b"invented-material", b"invented-event"
        environment = {
            "GITHUB_WORKSPACE": str(workspace),
            "RUNNER_TEMP": str(temporary),
            "GITHUB_EVENT_PATH": str(event),
        }
        modules = {"clang_ram_automatic_route": route, "clang_ram_direct_material": material}

        def facts(mode):
            return SimpleNamespace(
                st_dev=1,
                st_ino=10,
                st_size=3,
                st_mode=stat.S_IFREG | mode,
                st_uid=0,
                st_gid=0,
                st_nlink=1,
                st_mtime_ns=1,
                st_ctime_ns=2,
            )

        def raw_for(path, cap, single=True):
            raw = {event: event_body, workspace / route.POLICY: route_body, workspace / route.MATERIAL: material_body}[
                path
            ]
            self.assertLessEqual(len(raw), cap)
            return raw, (1, 2, len(raw), stat.S_IFREG | 0o600, 1000, 1, 1, 2)

        for mode in (0o4755, 0o2755, 0o1755):
            with self.subTest(mode=mode):
                phase = mock.Mock()
                with (
                    mock.patch.object(calibration, "root_path", side_effect=lambda name: Path(name)),
                    mock.patch.object(calibration.Path, "is_dir", autospec=True, return_value=True),
                    mock.patch.object(calibration.Path, "is_symlink", autospec=True, return_value=False),
                    mock.patch.object(
                        calibration.Path, "resolve", autospec=True, side_effect=lambda p, *, strict=False: p
                    ),
                    mock.patch.object(calibration.Path, "lstat", autospec=True, return_value=facts(mode)),
                    mock.patch.object(calibration.os, "geteuid", return_value=1000),
                    mock.patch.object(calibration.os, "access", return_value=False),
                    mock.patch.object(calibration, "pulse_read", side_effect=raw_for),
                    mock.patch.object(
                        calibration, "AUTO_ROUTE_POLICY", (len(route_body), hashlib.sha256(route_body).hexdigest())
                    ),
                    mock.patch.object(
                        calibration,
                        "AUTO_MATERIAL_POLICY",
                        (len(material_body), hashlib.sha256(material_body).hexdigest()),
                    ),
                    mock.patch.object(calibration, "pulse_git_pin") as stock,
                    mock.patch.object(calibration, "automatic_route_join") as join,
                ):
                    with self.assertRaises(ValueError):
                        calibration.automatic_route_visit(environment, workspace, temporary, phase, {}, modules)
                    stock.assert_not_called()
                    join.assert_not_called()
                    phase.execute.assert_not_called()
        ordinary = facts(0o755)
        exact = ("a" * 64, calibration.pulse_stamp(ordinary))
        with (
            mock.patch.object(calibration.Path, "lstat", autospec=True, return_value=ordinary),
            mock.patch.object(calibration, "pulse_git_pin", return_value=exact) as stock,
        ):
            self.assertEqual(calibration.automatic_git_preflight(git), exact)
            stock.assert_called_once_with(git)


def sha1_blob(kind, raw):
    return hashlib.sha1(kind + b" " + str(len(raw)).encode() + b"\0" + raw, usedforsecurity=False).hexdigest()


def invented_tree_sha1(bodies):
    # Independent literal raw native tree assembly, not the candidate parser.
    entries = {}
    dirs = {""}
    for path, data in bodies.items():
        parent, _, name = path.rpartition("/")
        oid = sha1_blob(b"blob", data)
        entries[path] = ("100644", "blob", oid)
        while parent:
            dirs.add(parent)
            parent = parent.rpartition("/")[0]
    for directory in sorted(dirs, key=lambda x: (x.count("/"), bool(x), x), reverse=True):
        direct = []
        for path, (mode, kind, oid) in entries.items():
            parent, _, name = path.rpartition("/")
            if parent == directory:
                key = name + ("/" if kind == "tree" else "")
                prefix = "40000" if kind == "tree" else mode
                direct.append((key, prefix.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(oid)))
        raw = b"".join(row for _, row in sorted(direct))
        digest = sha1_blob(b"tree", raw)
        if directory:
            entries[directory] = ("040000", "tree", digest)
        else:
            root = digest
    rows = b"".join(
        (mode + " " + kind + " " + oid + "\t" + path).encode() + b"\0"
        for path, (mode, kind, oid) in sorted(entries.items())
    )
    return root, rows


def fixture_sha1(edits, *, transition=False, omit_policy_change=False, mutate_policy=None):
    names = set(route.SELECTED + route.GATE_INPUTS + route.DOC_ONLY)
    names.update(("research/outside.cpp", "private-invented.txt"))
    previous = {name: ("original:" + name + "\n").encode() for name in names}
    previous[route.MATERIAL] = b"invented material binder input\n"
    previous[route.POLICY] = canonical(policy_for(previous))
    current = dict(previous)
    for name, body in edits.items():
        if body is None:
            current.pop(name)
        else:
            current[name] = body
    if transition or mutate_policy is not None:
        proposed = policy_for(current, previous if transition else None)
        if mutate_policy is not None:
            mutate_policy(proposed)
        current[route.POLICY] = canonical(proposed)
    if omit_policy_change:
        previous[route.POLICY] = current[route.POLICY]
    prior_tree, prior_rows = invented_tree_sha1(previous)
    prior_commit = commit(prior_tree)
    before = sha1_blob(b"commit", prior_commit)
    tree, rows = invented_tree_sha1(current)
    now = commit(tree, [before], marker="b")
    head = sha1_blob(b"commit", now)
    changed = sorted(name for name in set(previous) | set(current) if previous.get(name) != current.get(name))
    conventional = sorted(name for name in current if name.endswith((".cpp", ".hpp")))
    return {
        "head": head,
        "before": before,
        "current_commit": now,
        "previous_commit": prior_commit,
        "current_tree_raw": rows,
        "previous_tree_raw": prior_rows,
        "changed_raw": ("\0".join(changed) + "\0").encode() if changed else b"",
        "route_raw": current[route.POLICY],
        "material_raw": current[route.MATERIAL],
        "conventional": conventional,
        "material": material,
    }


class NativeSha1RouteTests(unittest.TestCase):
    def test_current_sha1_route_keeps_raw_policy_sha256_and_exact_diff(self):
        name = route.SELECTED[0]
        f = fixture_sha1({name: b"current invented SHA1\n"})
        actual = route.classify(**f, object_format="sha1")
        self.assertEqual(actual["schema"], "FLITZ_RAM_AUTOMATIC_NATIVE_ROUTE_SHA1_R1")
        self.assertEqual(actual["git_object_format"], "sha1")
        self.assertEqual(actual["roster"], [[name, "SELECTED_DIRECT"]])
        self.assertEqual(actual["route_policy_sha256"], hashlib.sha256(f["route_raw"]).hexdigest())
        self.assertEqual(actual["material_policy_sha256"], hashlib.sha256(f["material_raw"]).hexdigest())
        self.assertEqual(actual["decision"], "PILOT")
        with self.assertRaises((route.RouteHold, material.MaterialHold)):
            route.classify(**f)
        f["changed_raw"] += b"extra.txt\0"
        with self.assertRaises(route.RouteHold):
            route.classify(**f, object_format="sha1")

    def test_sha1_event_context_explicit_nonzero_and_same_format(self):
        f = fixture_sha1({route.SELECTED[0]: b"current\n"})
        env = environment()
        env.update(
            GITHUB_SHA=f["head"],
            GITHUB_WORKFLOW_SHA=f["head"],
            EXPECTED_HEAD=f["head"],
            FLITZ_AUTO_EXPECTED_BEFORE=f["before"],
            FLITZ_RAM_NATIVE_OBJECT_FORMAT="sha1",
        )
        self.assertEqual(route.context(env, object_format="sha1")["head"], f["head"])
        ev = event()
        ev.update(
            before=f["before"],
            after=f["head"],
            commits=[{"id": f["head"], "distinct": True}],
            head_commit={"id": f["head"], "distinct": True},
        )
        self.assertEqual(route.event_claim(canonical(ev), f["head"], f["before"], object_format="sha1")["commits"], 1)
        for bad in ("0" * 40, "a" * 64, f["head"]):
            env["FLITZ_AUTO_EXPECTED_BEFORE"] = bad
            with self.assertRaises(route.RouteHold):
                route.context(env, object_format="sha1")
        env["FLITZ_AUTO_EXPECTED_BEFORE"] = f["before"]
        env.pop("FLITZ_RAM_NATIVE_OBJECT_FORMAT")
        with self.assertRaises(route.RouteHold):
            route.context(env, object_format="sha1")

    def test_sha1_injected_seven_command_route_join_no_supplier(self):
        from pathlib import Path

        from tools.ci import clang_known_calibration as calibration

        policy_raw = Path(__file__).with_name("clang_ram_direct_enrollment.json").read_bytes()
        names = {row["path"] for row in material.enrollment(policy_raw)["conventional"]}
        roster = names | set(route.SELECTED + route.GATE_INPUTS + route.DOC_ONLY)
        previous = {name: ("invented " + name + "\n").encode() for name in roster}
        previous[route.MATERIAL] = policy_raw
        previous[route.POLICY] = canonical(policy_for(previous))
        current = dict(previous)
        changed = route.SELECTED[0]
        current[changed] = b"current invented\n"
        bt, br = invented_tree_sha1(previous)
        bc = commit(bt)
        before = sha1_blob(b"commit", bc)
        rt, rr = invented_tree_sha1(current)
        rc = commit(rt, [before], marker="b")
        head = sha1_blob(b"commit", rc)
        env = environment()
        env.update(
            GITHUB_SHA=head,
            GITHUB_WORKFLOW_SHA=head,
            EXPECTED_HEAD=head,
            FLITZ_AUTO_EXPECTED_BEFORE=before,
            FLITZ_RAM_NATIVE_OBJECT_FORMAT="sha1",
        )
        ev = event()
        ev.update(
            before=before,
            after=head,
            commits=[{"id": head, "distinct": True}],
            head_commit={"id": head, "distinct": True},
        )
        outputs = [(head + "\n").encode(), b"sha1\n", rc, bc, rr, br, (changed + "\0").encode()]
        calls = []

        def invoke(label, argv, cap):
            raw = outputs[len(calls)]
            self.assertLessEqual(len(raw), cap)
            calls.append(label)
            return actor_row(argv, raw), raw, b""

        receipt = calibration.automatic_route_join(
            env,
            canonical(ev),
            current[route.POLICY],
            policy_raw,
            "e" * 64,
            route,
            material,
            invoke,
            object_format="sha1",
        )
        self.assertEqual(len(calls), 7)
        self.assertEqual(receipt["schema"], "FLITZ_RAM_AUTOMATIC_ROUTE_RECEIPT_SHA1_R1")
        self.assertEqual(receipt["git_sha256"], "e" * 64)
        self.assertEqual(receipt["result"]["git_object_format"], "sha1")
        self.assertEqual(receipt["result"]["roster"], [[changed, "SELECTED_DIRECT"]])
        calls.clear()
        outputs[1] = b"sha256\n"
        with self.assertRaises(ValueError):
            calibration.automatic_route_join(
                env,
                canonical(ev),
                current[route.POLICY],
                policy_raw,
                "e" * 64,
                route,
                material,
                invoke,
                object_format="sha1",
            )
        self.assertEqual(len(calls), 2)

    def test_current_sha1_leaf_shape_at_native_cap(self):
        self.assertEqual(material.metadata_caps("sha256"), (768, 832))
        self.assertEqual(material.metadata_caps("sha1"), (832, 896))
        self.assertEqual(material.MAX_ROWS, 768)
        self.assertEqual(route.MAX_DIFF, 16384)
        # Both trees have 896 recursive native rows. Only the leaf count differs:
        # 832 leaves + 64 directories admits, 833 + 63 refuses LEAF_SHAPE.
        for leaf_count, directories in ((832, 64), (833, 63)):
            files = {
                (f"d{i:03d}/" if i < directories else "") + f"role{i:04d}.txt": b"native row\n"
                for i in range(leaf_count)
            }
            root, raw = invented_tree_sha1(files)
            self.assertEqual(raw.count(b"\x00"), 896)
            parsed = material.parse_rows(raw, "sha1")
            self.assertEqual(
                material.verify_tree(parsed, root, "sha1"), {"root": root, "rows": 896, "directories": directories + 1}
            )
            if leaf_count == 832:
                leaves, shape = route.leaves(raw, root, material, object_format="sha1")
                self.assertEqual(set(leaves), set(files))
                self.assertTrue(all(mode == "100644" for mode, _ in leaves.values()))
                expected_shape = canonical([[name, "100644"] for name in sorted(files)])
                self.assertEqual(shape, hashlib.sha256(expected_shape).hexdigest())
            else:
                with self.assertRaisesRegex(route.RouteHold, "^LEAF_SHAPE$"):
                    route.leaves(raw, root, material, object_format="sha1")
        with self.assertRaisesRegex(route.RouteHold, "^PATH_ROSTER$"):
            route.exact_paths([f"role{i:04d}.txt" for i in range(769)], material)
