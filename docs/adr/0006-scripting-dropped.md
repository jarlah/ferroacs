# ADR-0006: No general-purpose scripting

Status: accepted

## Decision
Dropped: SHELL and TELNET jobs, shell script executions, trigger scripts, syslog-event
scripts, SHELL_SCRIPT/TELNET_SCRIPT file types. Replaced by:
- the typed provisioning rule DSL (`ferroacs-rules`, ADR-0013), checked at load time;
- typed trigger actions: `Email`, `Webhook`, `StartJob`, `SetParam`.
TR069_SCRIPT is kept: it is a Download of a vendor configuration file, not code.

## Why
Scripts failed half-way through device sessions, needed a shell daemon pool, and were a
security hole. Typed rules cannot fail at runtime.
