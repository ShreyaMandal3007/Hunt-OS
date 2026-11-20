# Shell Subsystem (`/shell`)

This directory houses the interactive shell and command environment for Hunt OS.

## Principles
- Capability-aware command execution: The shell inspects and invokes userland binaries with explicitly passed capability tokens.
- Privacy mode: No ambient logging of commands or history to persistent disk without an explicit capability grant.
