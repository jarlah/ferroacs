# ADR-0008: Staged rollout

Status: accepted

Keep the old stop rules (`aN[/M]`, `cN[/M]`, `uN[/M]`, `nN`, `tN`). Add `stages`: a list of
caps (`Percent(p)` of the group or `Count(n)`) and a `soak` duration. Stage *k* admits a
device only if `started_count < cap_k`; the job advances to stage *k+1* when the stage is full
and `soak` has elapsed since the last admission with no stop rule tripped.

Canary selection is deterministic: a device is eligible for stage *k* only if
`hash(device_id, job_id) mod 10000 < cap_percent_k * 100` (percent stages), so the same
devices are canaries on every node, without coordination. Admission is an atomic
`UPDATE jobs SET started_count = started_count + 1 WHERE … AND started_count < $cap RETURNING`.
