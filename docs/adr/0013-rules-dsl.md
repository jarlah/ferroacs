# ADR-0013: Typed provisioning rule DSL

Status: accepted

A small expression language, parsed and type-checked against the unit type's parameter
schema when a rule set is saved. Example:

```
rule "guest wifi" priority 10
when param("Device.DeviceInfo.ModelName") ?? "" == "X1" and software_version >= "2.0"
set "Device.WiFi.SSID.2.SSID" = concat("guest-", serial)
set "Device.WiFi.SSID.2.Enable" = true
```

Types: `string`, `int`, `bool`. `param(path)` has type `T?` (the declared type of the path);
optionals must be unwrapped with `??` or tested with `exists(...)` before use, so evaluation
is **total**: a checked rule can never fail during a session. Unknown paths, writes to
read-only paths, type mismatches and invalid regex literals are load-time errors. There is no
division, no loops and no recursion. Builtins: `concat`, `lower`, `upper`, `contains`,
`starts_with`, `ends_with`, `matches(regex literal)`, `str(int)`, `len`.
Context vars: `serial`, `oui`, `product_class`, `software_version`, `ip`, `unit_type`,
`profile`.
