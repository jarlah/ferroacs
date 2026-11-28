# ADR-0007: USP firmware upgrade

Status: accepted

`Operate Device.DeviceInfo.FirmwareImage.<n>.Download()` with `URL`, `AutoActivate=true`,
`FileSize`, `CheckSumAlgorithm=SHA-256`, `CheckSum`. `<n>` is the inactive image
(`Status != Active`, default 2). Success = `OperationComplete` without error **and**
`SoftwareVersion` equal to the job's target version on the next `Boot!` event.
