import VeriGate.ApprovalResolution
import VeriGate.ActorBoundEnvelope
import VeriGate.AuthenticatedEnvelope
import VeriGate.ConfirmationProvenance
import VeriGate.MethodRefinement
import VeriGate.MultiMonitor
import VeriGate.PathBinding
import VeriGate.PersistentRecovery
import VeriGate.PublishedBoundary
import VeriGate.TemporalPolicy

#print axioms VeriGate.ApprovalResolution.legacy_timeout_allow_counterexample
#print axioms VeriGate.ApprovalResolution.legacy_timeout_deny_is_denied
#print axioms VeriGate.ApprovalResolution.strict_timeout_closes
#print axioms VeriGate.ApprovalResolution.strict_allowAlways_closes
#print axioms VeriGate.ApprovalResolution.strict_digest_mismatch_has_no_effect
#print axioms VeriGate.ApprovalResolution.strict_allow_once_effect_once
#print axioms VeriGate.ApprovalResolution.strict_run_emits_at_most_one
#print axioms VeriGate.ApprovalResolution.strict_run_effect_matches_receipt
#print axioms VeriGate.ActorBoundEnvelope.full_budget_chain
#print axioms VeriGate.ActorBoundEnvelope.effect_actor_matches_approved_principal
#print axioms VeriGate.ActorBoundEnvelope.effect_has_exact_field_ui_approval
#print axioms VeriGate.ActorBoundEnvelope.UnsafeActorExample.actor_check_removal_allows_cross_principal_effect
#print axioms VeriGate.AuthenticatedEnvelope.full_budget_chain
#print axioms VeriGate.AuthenticatedEnvelope.effect_has_matching_ui_approval
#print axioms VeriGate.AuthenticatedEnvelope.unissued_seal_cannot_confirm
#print axioms VeriGate.AuthenticatedEnvelope.attacker_guess_cannot_confirm
#print axioms VeriGate.AuthenticatedEnvelope.field_mutation_stutters
#print axioms VeriGate.AuthenticatedEnvelope.reused_challenge_cannot_confirm
#print axioms VeriGate.AuthenticatedEnvelope.timeout_then_signed_late_delivery_has_no_authority
#print axioms VeriGate.AuthenticatedEnvelope.signed_matching_envelope_effect_once
#print axioms VeriGate.ConfirmationProvenance.full_budget_chain
#print axioms VeriGate.ConfirmationProvenance.capacity_nonincreasing_without_confirmation
#print axioms VeriGate.ConfirmationProvenance.terminal_nonrevival
#print axioms VeriGate.ConfirmationProvenance.timeout_then_late_allow_has_no_authority
#print axioms VeriGate.ConfirmationProvenance.restart_and_replan_cannot_confirm
#print axioms VeriGate.ConfirmationProvenance.two_budget_rejects_third_issue
#print axioms VeriGate.budget_safety
#print axioms VeriGate.applyAction_sound
#print axioms VeriGate.applyAction_complete
#print axioms VeriGate.reachable_iff_run
#print axioms VeriGate.run_fin_budget_safety
#print axioms VeriGate.invoke_refines
#print axioms VeriGate.invoke_emits_at_most_one
#print axioms VeriGate.denied_stutters
#print axioms VeriGate.runMethods_refines
#print axioms VeriGate.runMethods_eventLog
#print axioms VeriGate.runMethods_fin_budget_safety
#print axioms VeriGate.MethodExample.stale_attempt_is_denied
#print axioms VeriGate.MultiMonitor.first_monitor_safe
#print axioms VeriGate.MultiMonitor.one_root_many_subagents_share_budget
#print axioms VeriGate.MultiMonitor.one_root_many_subagents_preserve_actor_binding
#print axioms VeriGate.MultiMonitor.local_budget_safe_not_globally_compositional
#print axioms VeriGate.MultiMonitor.two_independent_roots_can_duplicate_one_approval
#print axioms VeriGate.MultiMonitor.same_sealed_confirmation_has_two_effects
#print axioms VeriGate.durable_reachable_safe
#print axioms VeriGate.durable_budget_safety
#print axioms VeriGate.durable_fin_budget_safety
#print axioms VeriGate.RecoveryExample.ambiguous_recovery
#print axioms VeriGate.TemporalPolicy.phase_capacity_antitone
#print axioms VeriGate.TemporalPolicy.permitted_later_implies_earlier
#print axioms VeriGate.TemporalPolicy.history_policy_tightens
#print axioms VeriGate.TemporalPolicy.history_budget_monotone
#print axioms VeriGate.TemporalPolicy.history_permission_does_not_appear
#print axioms VeriGate.TemporalPolicy.resetting_age_would_reopen_medium
#print axioms VeriGate.PathBinding.pathname_check_has_toctou_counterexample
#print axioms VeriGate.PathBinding.changed_object_is_denied
#print axioms VeriGate.PathBinding.stable_handle_uses_only_approved
#print axioms VeriGate.PathBinding.stable_executor_uses_only_approved_once
#print axioms VeriGate.PathBinding.closed_executor_dispatch_stutters
#print axioms VeriGate.PathBinding.consumed_executor_dispatch_stutters
#print axioms VeriGate.PublishedBoundary.effects_at_most_once
#print axioms VeriGate.PublishedBoundary.effects_match_approved_digest
#print axioms VeriGate.PublishedBoundary.effects_require_explicit_allow_once
#print axioms VeriGate.PublishedBoundary.timeout_has_no_effect
#print axioms VeriGate.PublishedBoundary.allow_always_has_no_effect
#print axioms VeriGate.PublishedBoundary.mismatch_retires_authority
#print axioms VeriGate.PublishedBoundary.crash_unknown_does_not_retry
#print axioms VeriGate.PublishedBoundary.pre_effect_crash_is_ambiguous
#print axioms VeriGate.UnsafeExample.one_permit_two_effects
