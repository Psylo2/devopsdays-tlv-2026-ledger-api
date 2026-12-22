package lab.gate

import rego.v1

# Shared base input: a fully attested DEV build
good_input := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{
			"kind": "unit-test",
			"verified": true,
			"predicate": {"failed": 0},
		},
	],
}

# --- allow ---

test_allow_dev if {
	allow with input as good_input
}

test_allow_staging_with_scan if {
	allow with input as object.union(good_input, {
		"stage": "STAGING",
		"evidence": array.concat(
			good_input.evidence,
			[{"kind": "security-scan", "verified": true, "predicate": {"critical": 0, "high": 2}}],
		),
	})
}

# --- deny: no build-identity ---

test_deny_no_build_identity if {
	deny["no verified build-identity evidence"] with input as object.union(good_input, {"evidence": []})
}

test_allow_has_build_identity if {
	not deny["no verified build-identity evidence"] with input as good_input
}

# --- deny: signature not verified ---

test_deny_signature_not_verified if {
	deny["build-identity signature not verified"] with input as object.union(good_input, {
		"evidence": [{"kind": "build-identity", "verified": true, "predicate": {"signatureVerified": false, "tree": "abc123"}}],
	})
}

test_allow_signature_verified if {
	not deny["build-identity signature not verified"] with input as good_input
}

# --- deny: wrong tree ---

test_deny_wrong_tree if {
	deny["build-identity belongs to different content"] with input as object.union(good_input, {
		"evidence": [{"kind": "build-identity", "verified": true, "predicate": {"signatureVerified": true, "tree": "deadbeef"}}],
	})
}

test_allow_correct_tree if {
	not deny["build-identity belongs to different content"] with input as good_input
}

# --- deny: no unit-test ---

test_deny_no_unit_test if {
	deny["no verified unit-test evidence"] with input as object.union(good_input, {
		"evidence": [{"kind": "build-identity", "verified": true, "predicate": {"signatureVerified": true, "tree": "abc123"}}],
	})
}

test_allow_has_unit_test if {
	not deny["no verified unit-test evidence"] with input as good_input
}

# --- deny: test failures ---

test_deny_test_failures if {
	deny["unit tests have failures"] with input as object.union(good_input, {
		"evidence": [
			{"kind": "build-identity", "verified": true, "predicate": {"signatureVerified": true, "tree": "abc123"}},
			{"kind": "unit-test", "verified": true, "predicate": {"failed": 1}},
		],
	})
}

test_allow_no_test_failures if {
	not deny["unit tests have failures"] with input as good_input
}

# --- deny: STAGING missing scan ---

test_deny_staging_no_scan if {
	deny["no verified security-scan evidence"] with input as object.union(good_input, {"stage": "STAGING"})
}

test_allow_dev_no_scan if {
	not deny["no verified security-scan evidence"] with input as good_input
}

# --- deny: STAGING critical findings ---

test_deny_staging_critical if {
	deny["security scan has critical findings"] with input as object.union(good_input, {
		"stage": "STAGING",
		"evidence": array.concat(
			good_input.evidence,
			[{"kind": "security-scan", "verified": true, "predicate": {"critical": 1, "high": 0}}],
		),
	})
}

test_allow_staging_no_critical if {
	not deny["security scan has critical findings"] with input as object.union(good_input, {
		"stage": "STAGING",
		"evidence": array.concat(
			good_input.evidence,
			[{"kind": "security-scan", "verified": true, "predicate": {"critical": 0, "high": 5}}],
		),
	})
}

# --- PROD: shared base with scan ---

prod_input := object.union(good_input, {
	"stage": "PROD",
	"evidence": array.concat(
		good_input.evidence,
		[
			{"kind": "security-scan", "verified": true, "predicate": {"critical": 0, "high": 0}},
			{"kind": "release-approval", "verified": true, "predicate": {"role": "Release Manager", "approver": "Rita", "ticket": "CHG001"}},
		],
	),
})

# --- allow: PROD with correct approval ---

test_allow_prod_with_release_manager if {
	allow with input as prod_input
}

# --- deny: PROD no approval ---

test_deny_prod_no_approval if {
	deny["no verified release-approval evidence"] with input as object.union(prod_input, {
		"evidence": array.concat(
			good_input.evidence,
			[{"kind": "security-scan", "verified": true, "predicate": {"critical": 0, "high": 0}}],
		),
	})
}

test_allow_prod_has_approval if {
	not deny["no verified release-approval evidence"] with input as prod_input
}

# --- deny: PROD wrong role ---

test_deny_prod_wrong_role if {
	some msg in deny
	msg with input as object.union(prod_input, {
		"evidence": array.concat(
			good_input.evidence,
			[
				{"kind": "security-scan", "verified": true, "predicate": {"critical": 0, "high": 0}},
				{"kind": "release-approval", "verified": true, "predicate": {"role": "Developer", "approver": "Dave", "ticket": "CHG002"}},
			],
		),
	})
}

test_allow_prod_correct_role if {
	count(deny) == 0 with input as prod_input
}
