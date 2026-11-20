# Hunt OS Capability-Based Security Architecture

**Status**: Draft v0.1  
**Target Architecture**: Bare-metal x86_64  
**Classification**: System Specification  

---

## 1. Principles of Capability Security

Hunt OS implements an object-capability security model. Ambient authority (such as POSIX superuser/root UID 0, global filesystem paths, or ambient socket access) is completely eliminated.

### Foundational Invariants
1. **Unforgeability**: Capabilities are stored strictly in kernel-managed memory structures (Capability Nodes or CNodes). Userland cannot forge, modify, or fabricate a capability descriptor.
2. **Explicit Authority Delegation**: An entity can only perform an action or access an object if it holds an explicit capability conferring that right.
3. **Principle of Least Privilege**: Capabilities can be *minted* with diminished rights before being delegated across trust boundaries.
4. **Revocability**: Holding a capability with revocation authority allows invalidating all capabilities derived from it.

---

## 2. Capability Descriptor Layout

Each capability is represented in the kernel as an aligned 128-bit structure:

```text
 127        120 119        112 111                                   64 63                          0
+--------------+--------------+----------------------------------------+------------------------------+
|  Type (8-bit)| Rights (8-bit)| Badge / Guard / Generation (48-bit)    | Object Ptr / Frame ID (64-bit)|
+--------------+--------------+----------------------------------------+------------------------------+
```

### Capability Types (`Type`: 8 bits)
- `0x00`: `Null` — empty slot.
- `0x01`: `UntypedMemory` — contiguous physical memory range that can be retyped.
- `0x02`: `PhysicalFrame` — 4 KB or 2 MB physical memory frame for paging.
- `0x03`: `PageTable` — x86_64 PML4, PDPT, PD, or PT paging structure.
- `0x04`: `Endpoint` — IPC communication channel for synchronous message rendezvous.
- `0x05`: `Notification` — asynchronous atomic 64-bit signal/event mask.
- `0x06`: `TCB` — Thread Control Block (registers, priority, CSpace root, VSpace root).
- `0x07`: `CNode` — array of capability slots.
- `0x08`: `IOPort` — access privilege to an x86 I/O port range (e.g. `0x3F8`-`0x3FF`).
- `0x09`: `IrqHandler` — capability to bind and acknowledge a specific interrupt vector.
- `0x0A`: `Network` — capability to send/receive network frames through a virtual or physical NIC.

### Rights Bitmask (`Rights`: 8 bits)
- `Bit 0` (`0x01`): `Read` — permission to inspect data or receive messages.
- `Bit 1` (`0x02`): `Write` — permission to modify data or send messages.
- `Bit 2` (`0x04`): `Execute` — permission to execute code in memory frames.
- `Bit 3` (`0x08`): `Grant` — permission to transfer capabilities over an Endpoint.
- `Bit 4` (`0x10`): `Mint` — permission to derive a sub-capability with equal or reduced rights.
- `Bit 5` (`0x20`): `Revoke` — permission to revoke derived child capabilities.

---

## 3. Capability Operations

1. **`cap_mint(dest_cnode, dest_slot, src_cnode, src_slot, new_rights, badge)`**:
   Derives a new capability from `src_slot` with rights subset `new_rights` and optional badge, storing it in `dest_slot`.
2. **`cap_copy(dest_cnode, dest_slot, src_cnode, src_slot)`**:
   Duplicates the capability reference without altering rights.
3. **`cap_move(dest_cnode, dest_slot, src_cnode, src_slot)`**:
   Moves the capability reference, zeroing the source slot.
4. **`cap_revoke(cnode, slot)`**:
   Recursively invalidates all capabilities derived from this slot.
5. **`cap_delete(cnode, slot)`**:
   Clears the capability slot and decrements the target object's reference count.

---

## 4. Key Architectural Decisions Needed

The following capability model decisions require user confirmation before proceeding to Phase 2 (Kernel Core & Capabilities):

### [DECISION NEEDED - CAP-1] Capability Derivation Tracking (CDT vs Generations)
- **Option 1 (Recommended - Explicit CDT Tree)**: Maintain a doubly-linked Capability Derivation Tree in kernel node headers (like seL4). Enables immediate, deterministic cascading revocation, but requires 16 bytes of kernel overhead per capability slot.
- **Option 2 (Generation / Epoch Counter)**: Assign a 32-bit generation counter to each minted group. Revocation increments the counter; child capabilities are lazily invalidated upon lookup. Saves kernel memory but requires counter-overflow management.

### [DECISION NEEDED - CAP-2] Userland Capability Passing Convention
- **Option 1 (Recommended - Slot Index Handle)**: Userland passes a 32-bit integer representing the slot index within its local CSpace table in CPU register `RDI`. Simple, efficient, and fits directly in general-purpose registers.
- **Option 2 (Hierarchical CSpace Path)**: Userland passes a depth + 64-bit bitfield path to traverse multi-level CNode trees, supporting unbounded capability tables.

### [DECISION NEEDED - CAP-3] Handling Legacy C Libraries & Ambient Paths
- **Option 1 (Recommended - Capability VFS Shim)**: Provide a userspace capability-wrapping layer for ported C software: standard paths (e.g. `/etc/config`) are resolved against a directory capability provided in the process's initial capability bundle.
- **Option 2 (Pure Native APIs Only)**: No POSIX translation layer; all ported software must be refactored to consume native capability descriptors directly.

### [DECISION NEEDED - CAP-4] Dynamic Kernel Memory Allocation Model
- **Option 1 (Recommended - seL4 Untyped Memory Model)**: Kernel has zero internal dynamic heap allocator. All kernel objects (page tables, TCBs, CNodes) are retyped from user-owned `UntypedMemory` capabilities. Prevents kernel memory exhaustion attacks.
- **Option 2 (Monolithic Kernel Heap)**: Kernel maintains an internal slab/buddy allocator for kernel objects, enforcing per-process quotas via process control blocks.
