# ferroacs-jobs

The job scheduler. Every node runs it; a Postgres lease ensures that only one tick runs at a
time across the cluster. Each tick:

- **Staged rollout** (ADR-0008): maintains each stage's admission limit. The next stage opens
  once every device in the current stage has reported and the soak time has passed.
- **Stop rules** (`aN`, `cN/M`, `nN`, `tN`, …): pauses a job when one trips.
- **Unconfirmed timeout**: a device run with no result in time becomes UNCONFIRMED_FAILED.
- **KICK jobs**: enqueues connection requests for every device in the group.
- **Sweeps**: removes expired CWMP sessions.

Admission itself happens during device sessions (in `ferroacs-storage::jobs`) as a single
atomic conditional update.
