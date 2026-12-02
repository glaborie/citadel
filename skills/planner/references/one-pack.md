# When one pack is enough

Most requests are one enquiry and one node. A plan with two nodes costs a
planning call, a gate and a second model loop; split only when the request
actually contains two jobs.

## Keep one node when

- the request names one deliverable ("open a PR", "read the logs", "what does
  the runbook say"), even if it mentions another tool or area in passing;
- the second specialist would only repeat evidence the first node already has;
- the request is ambiguous about the second job. A wrong second node spends an
  approval on something nobody asked for.

## Split when

- the request names two jobs with different owners ("find out why, then open an
  issue"), and the second needs the first's result;
- the two jobs are independent and both are explicitly asked for;
- a step is explicitly conditional ("if needed", "only if it is still failing").

## What is not your job

Deciding whether the work is allowed, which tools exist, or whether an action
needs approval. The candidate list bounds the packs, every tool call is
authorised on its own, and a T1 write waits for a human regardless of the plan.
