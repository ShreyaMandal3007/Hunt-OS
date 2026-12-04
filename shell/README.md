# Shell Subsystem (`/shell`)

This directory houses the interactive shell and command environment for Hunt OS.

## Principles
- Capability-aware command execution: The shell inspects and invokes userland binaries with explicitly passed capability tokens.
- Privacy mode: No ambient logging of commands or history to persistent disk without an explicit capability grant.

## Implemented Kernel Shell (`kernel/src/shell/mod.rs`) & Built-In Tools (`kernel/src/tools.rs`)
- `hsh`: Command history (`history`, `!n`), Tab completion, multi-stage pipelines (`|`: `grep`, `head`, `count`), background job control (`&`, `jobs`, `fg`, `kill`), ANSI 16-color output, and embedded scripting (`let`, `$var`, `if/then/else/fi`, `for/in/do/done`).
- Built-in security tools: `hex` (viewer/patcher), `disasm` (x86_64 instruction decoder), `kmem` (memory/paging & vault inspection), and `why` (app origin, SHA-256, `CNode` capabilities, network connections).
