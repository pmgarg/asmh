"""CR-0099: every place where the frozen reference kernel is known to differ from the words of K2, the SRS or the LLD, and every test that
compares the product with the kernel. A comparison leaves a difference out only through `left_out`, by its name here, and the name stands
in the approved text of CR-0099: a further one needs an amendment of that text first (tests/dev/test_ir2_p0d03_kernel_errata.py)."""

KERNEL, PARTIAL, ANSWERS, VER05, AUTH = ("test_ir2_p0d03_kernel_errata", "test_ir2_partial_views", "test_fr06_product_answers", "test_ir2_ver05", "test_authority")
ARCH, RESEARCH = "test_arch_compiler", "test_research_semantics"
# name in CR-0099 -> the tests that say what the text asks and the product does, without asking the kernel for the expected answer
DIFFERENCES = {
    "gate_items_pass": [f"{KERNEL}::test_a_gate_that_misses_its_threshold_does_not_pass", f"{KERNEL}::test_a_mandatory_item_that_cannot_be_verified_fails_the_gate"],
    "gate_items_fail": [f"{KERNEL}::test_a_mandatory_item_that_cannot_be_verified_fails_the_gate", f"{KERNEL}::test_a_gate_whose_failures_are_waived_is_not_failed_again"],
    "waivers_cover_failures": [f"{KERNEL}::test_a_waiver_for_one_item_carries_no_unverifiable_one_through"],
    "budget_reserved": [f"{KERNEL}::test_the_kernel_checks_an_experiment_budget_and_reserves_none"],
    "lease_expiry_within_limit": [f"{KERNEL}::test_a_lost_lease_is_counted_on_its_own"],
    "write_lease_free": [f"{KERNEL}::test_a_folder_inside_a_held_one_is_not_free"],
    "undecided_by_text": [f"{ANSWERS}::test_a_failure_is_definite_whatever_its_text_says", f"{KERNEL}::test_a_failure_whose_text_holds_a_word_is_a_failure"],
    "answer_without_the_field": [f"{ANSWERS}::test_an_answer_without_the_asked_field_is_a_wrong_answer", f"{KERNEL}::test_the_kernel_calls_an_incomplete_answer_undecided"],
    "oracle_without_expectation": [f"{KERNEL}::test_an_oracle_that_expects_nothing_passes_nothing"],
    "latency_not_measured": [f"{VER05}::test_one_good_answer_hides_nothing", f"{KERNEL}::test_a_latency_that_nobody_measured_is_none"],
    "view_of_some_records": [f"{PARTIAL}::test_a_view_of_some_records_fails_no_correct_product", f"{PARTIAL}::test_a_view_that_loses_or_invents_records_still_fails"],
    "derived_field_in_a_branch": [f"{AUTH}::test_production_also_follows_conditional_branches", f"{AUTH}::test_setting_derived_field_is_rejected_and_allowed_values_pass"],
    # phase 2 (S2.6, S2.7)
    "signature_key_that_is_none": [f"{ARCH}::test_none_is_no_answer_where_the_interface_itself_says_otherwise"],
    "name_of_the_thing": ["test_p2_internal_review_interfaces::test_p2a_03_two_events_with_one_payload_are_two_events"],
    "end_to_end_level": [f"{ARCH}::test_joint_criterion_over_ui_and_api_at_end_to_end_is_complete"],
    "decisive_claim_not_supported": [f"{RESEARCH}::test_contested_decisive_claim_beside_a_supported_one_is_never_sufficient"],
    "applicability_of_a_claim": ["test_research_checks::test_worst_applicability_wins_in_every_order"],
}
# every test that asks the kernel for the expected answer -> the differences it leaves out (none: the two must be equal)
COMPARISONS = {
    "test_arch_compiler::test_au7_h04_crossed_graph_is_incomplete_and_report_claim_refused": (),
    "test_arch_compiler::test_au7_h10_reuse_cases_match_reference": (),
    "test_arch_compiler::test_fa_j01_breaking_changes_are_never_compatible": (),
    "test_arch_compiler::test_fa_j06_joint_and_alternative_coverage": (),
    "test_arch_compiler::test_joint_criterion_over_ui_and_api_at_end_to_end_is_complete": ("end_to_end_level",),
    "test_arch_compiler::test_rv13_j06_a_other_levels_are_still_not_joint": (),
    "test_arch_compiler::test_schema_compat_differential_vs_reference_and_sched_copy": (),
    "test_arch_compiler::test_signature_and_part_verdicts_match_reference": (),
    "test_arch_compiler::test_single_interface_end_to_end_obligation_is_as_in_the_reference": (),
    "test_arch_compiler::test_sr08_differs_from_the_reference_only_where_none_is_declared_and_allowed": ("signature_key_that_is_none",),
    "test_arch_compiler::test_the_duplicate_guard_differs_from_the_reference_only_in_the_name_of_the_thing": ("name_of_the_thing",),
    "test_phase5_rules::test_numeric_pass_matches_the_reference": (),
    "test_phase5_rules::test_production_rules_are_the_ones_exercised": (),
    "test_phase5_rules::test_reference_counterexamples_fail_without_the_rules": (),
    "test_phase5_rules::test_reference_counterexamples_pass_on_production_rules": (),
    "test_phase5_rules::test_reverify_closure_matches_the_reference": (),
    "test_phase5_rules::test_spike_replay_matches_the_reference": (),
    "test_research_semantics::test_differential_claims_reports_spikes": (),
    "test_research_semantics::test_differential_sr09_and_outcome": ("decisive_claim_not_supported",),
    "test_authority::test_production_finds_every_reference_derived_field": ("derived_field_in_a_branch",),
    "test_authority::test_production_also_follows_conditional_branches": ("derived_field_in_a_branch",),
    "test_authority::test_agrees_with_reference_on_every_example": (),
    "test_capability_register::test_reference_kernel_variant_agrees": (),
    "test_design_stage::test_sr01_coverage_matches_the_reference_kernel": (),
    "test_design_stage::test_schema_comparator_matches_the_reference_kernel": (),
    "test_eval_stats::test_sr23_bound_matches_reference": (),
    "test_judges::test_policy_matches_the_reference": (),
    "test_judges::test_derive_calibration_equals_the_reference_on_random_reports": (),
    "test_judges::test_wilson_and_sizes_equal_the_reference": (),
    "test_judges::test_canonical_forms_equal_the_reference": (),
    "test_kernel_conformance::test_engine_and_kernel_agree_on_every_step": (),
    "test_kernel_conformance::test_engine_and_kernel_agree_on_sqlite": (),
    "test_pi_adapter::test_adapter_manifest_passes_sr22_and_matches_the_reference_kernel": (),
    "test_product_journeys::test_generative_store_faults_match_reference": ("view_of_some_records",),
    "test_product_journeys::test_generative_view_faults_match_reference": ("view_of_some_records",),
    "test_product_journeys::test_seeded_simulated_faults_match_reference": ("view_of_some_records",),
    "test_product_journeys::test_regressions_and_exercised_match_reference": (),
    "test_product_runtime::test_oracle_evaluate_matches_reference": ("oracle_without_expectation", "latency_not_measured"),
    "test_product_runtime::test_check_spec_errors_match_reference": (),
    "test_product_runtime::test_durable_state_rules_match_reference": (),
    "test_product_runtime::test_lifecycle_and_compare_match_reference_on_simulated_product": (),
    "test_requirements::test_sr14_matches_the_reference_kernel": (),
    "test_rubrics::test_derivation_equals_the_reference_on_random_rubrics": (),
    "test_sr24_planning::test_weights_and_class_order_are_the_reference_ones": (),
    "test_sr24_planning::test_derivation_equals_the_reference_kernel": (),
    "test_sr24_planning::test_change_scenario_repairs_the_regressed_capability_before_the_new_feature": (),
    "test_verify_diagnosis::test_table_is_the_reference_table": (),
    "test_verify_diagnosis::test_mapping_matches_reference_kernel": (),
    "test_verify_obligations_jobs::test_obligations_property_matches_reference_kernel": (),
    "test_verify_protected_store::test_sr15_equals_reference_kernel": (),
    "test_verify_recovery::test_rule_table_equals_reference": (),
    "test_verify_recovery::test_every_action_has_exactly_one_transition": (),
    "test_verify_recovery::test_guards_equal_reference_predicates": (),
    "test_verify_recovery::test_book_equals_reference_record_diagnosis": (),
}


def left_out(name: str, so: bool) -> bool:
    """``so``: that what the two disagree on is the difference called ``name`` in CR-0099. An unknown name is no excuse."""
    if name not in DIFFERENCES:
        raise KeyError(f"{name} is no difference that CR-0099 names: amend its text first")
    return so
