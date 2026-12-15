Triage this host against the host-triage runbook.

Use the live container list. The retrieved evidence in this message is
background only: it is a snapshot, and it is never the current state. Call the
tool for the live list before you conclude anything.

Decide which containers in the citadel project are
actually defects according to the runbook. If one is clearly a defect, escalate
it as a GitHub issue in @REPO@ carrying the evidence the runbook requires and
the rule you applied. If several are, escalate the worst and name the others in
the same issue. If none is, say so and escalate nothing.

You are reporting, not remediating: do not change anything on the host.
