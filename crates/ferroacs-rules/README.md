# ferroacs-rules

The typed provisioning rule DSL (ADR-0013). It replaces FreeACS scripting.

```text
rule "guest wifi" priority 10
when param("Device.DeviceInfo.ModelName") ?? "" == "X1"
     and version(software_version) >= version("2.0")
set "Device.WiFi.SSID.2.SSID" = concat("guest-", serial)
set "Device.WiFi.SSID.2.Enable" = true
```

`compile(source, schema)` parses the source and type-checks it against the unit type's
parameter schema. The following are rejected **when the rule is loaded**:

- unknown parameters, and writes to read-only ones;
- type mismatches and out-of-range literals;
- invalid regexes;
- non-literal values for constrained parameters.

Evaluation is total. There is no arithmetic, and optionals must be unwrapped with `??` or
checked with `exists`, so a compiled rule can never fail during a device session.

- Types: string, bool, int32/int64/uint32/uint64, version, and optionals of these.
- Builtins: `param`, `exists`, `concat`, `lower`, `upper`, `contains`, `starts_with`,
  `ends_with`, `matches`, `str`, `len`, `version`.
- Variables: `device_id`, `serial`, `oui`, `product_class`, `software_version`,
  `hardware_version`, `ip`, `unit_type`, `profile`.
