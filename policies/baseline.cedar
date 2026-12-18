// AegisFleet Baseline Cedar Policy (aligned with docs/design/SAFETY_AND_DISPATCH.md)
// Deny-by-default; forbid unconditionally overrides permit.

// 1. Unconditionally forbid arbitrary Shell across ALL autonomy levels (L0-L4).
forbid (
  principal,
  action,
  resource
) when {
  context.actionKind == "Shell"
};

// 2. Forbid L3 autonomous forward execution on R3, Tailscale ACL changes, or uncompensated actions.
forbid (
  principal,
  action == Action::"ExecuteForward",
  resource
) when {
  context.autonomy == "L3" &&
  (context.risk == "R3" || context.actionKind == "TailscaleAclApply" || context.rollbackKind == "None")
};

// 3. Mirror identical L3 restrictions for half-open probes.
forbid (
  principal,
  action == Action::"ExecuteHalfOpenProbe",
  resource
) when {
  context.autonomy == "L3" &&
  (context.risk == "R3" || context.actionKind == "TailscaleAclApply" || context.rollbackKind == "None")
};

// 4. Kill-switch and non-closed breaker block forward execution.
forbid (
  principal,
  action == Action::"ExecuteForward",
  resource
) when {
  context.killSwitch != "clear" || context.breaker == "open" || context.breaker == "half_open"
};

// 5. Kill-switch and open breaker block half-open probes.
forbid (
  principal,
  action == Action::"ExecuteHalfOpenProbe",
  resource
) when {
  context.killSwitch != "clear" || context.breaker == "open"
};

// 6. Half-open probe requires both single probe slot and active resource lease.
forbid (
  principal,
  action == Action::"ExecuteHalfOpenProbe",
  resource
) when {
  context.breaker == "half_open" &&
  !(context.halfOpenProbeSlot == true && context.holdsLease == true)
};

// 7. Forward execution under L3 requires authenticated_probe evidence trust & active fault on in-lease resample.
forbid (
  principal,
  action == Action::"ExecuteForward",
  resource
) when {
  context.autonomy == "L3" &&
  (context.evidenceTrust != "authenticated_probe" || context.faultActiveOnCheck != true)
};

// 8. Permit bounded L3 R1 Runbook forward execution when all gates pass.
permit (
  principal,
  action == Action::"ExecuteForward",
  resource
) when {
  context.autonomy == "L3" &&
  context.risk == "R1" &&
  context.whitelisted == true &&
  context.holdsLease == true &&
  context.hasVerifyProbe == true &&
  context.rollbackBound == true &&
  context.rollbackKind != "None" &&
  context.cooldownActive == false &&
  context.evidenceTrust == "authenticated_probe" &&
  context.faultActiveOnCheck == true
};

// 9. Permit L2 human-approved forward execution only for known write risks R1/R2/R3.
// Required predicate: context.risk in ["R1", "R2", "R3"].
// cedar-go v1.9.4 evaluates `in` as entity hierarchy only; a string `in` a set
// is a type error that fail-closes every L2 permit. Set.contains is that same
// membership test on this engine. Empty, unknown, and R0 never match.
permit (
  principal,
  action == Action::"ExecuteForward",
  resource
) when {
  context.autonomy == "L2" &&
  ["R1", "R2", "R3"].contains(context.risk) &&
  context.humanApproved == true &&
  context.holdsLease == true &&
  context.hasVerifyProbe == true
};

// 10. Permit single fenced half-open probe when whitelisted and holding probe slot + lease.
permit (
  principal,
  action == Action::"ExecuteHalfOpenProbe",
  resource
) when {
  context.autonomy == "L3" &&
  context.risk == "R1" &&
  context.whitelisted == true &&
  context.breaker == "half_open" &&
  context.halfOpenProbeSlot == true &&
  context.holdsLease == true &&
  context.hasVerifyProbe == true &&
  context.rollbackBound == true &&
  context.rollbackKind != "None" &&
  context.evidenceTrust == "authenticated_probe" &&
  context.faultActiveOnCheck == true
};

// 11. Permit bound deterministic rollback when still holding active lease (never blocked by breaker or kill-switch).
permit (
  principal,
  action == Action::"ExecuteRollback",
  resource
) when {
  context.rollbackBound == true &&
  context.rollbackKind != "None" &&
  context.holdsLease == true
};
