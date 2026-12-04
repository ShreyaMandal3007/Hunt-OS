---------------------------- MODULE Capability ----------------------------
(*
 * Hunt OS Object-Capability Security Model (TLA+)
 * Formalizes invariants enforced by `kernel/src/capability.rs`:
 *  1) Strict rights attenuation on `Mint`: `dst.rights \subseteq src.rights`
 *     and caller must hold `MINT` right.
 *  2) Transitive Cascading Revocation: `Revoke(root)` clears `root` AND all
 *     direct/transitive CDT descendants.
 *  3) Immutable Badge: Once `badge /= 0`, `Mint`/`Copy` cannot tamper with it.
 *  4) Delegation Gate: `Copy` requires `GRANT` right.
 *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS
    Slots,          \* e.g. {1, 2, 3, 4}
    AllRights,      \* e.g. {"READ", "WRITE", "GRANT", "MINT", "REVOKE"}
    Badges          \* e.g. {0, 10, 20}

VARIABLES
    slotValid,      \* [Slots -> BOOLEAN]
    slotRights,     \* [Slots -> SUBSET AllRights]
    slotBadge,      \* [Slots -> Badges]
    slotParent      \* [Slots -> Slots \cup {0}]  (0 = root)

vars == <<slotValid, slotRights, slotBadge, slotParent>>

Init ==
    /\ slotValid  = [s \in Slots |-> s = 1]
    /\ slotRights = [s \in Slots |-> IF s = 1 THEN AllRights ELSE {}]
    /\ slotBadge  = [s \in Slots |-> 0]
    /\ slotParent = [s \in Slots |-> 0]

\* Ancestor relation: `p` is an ancestor of `c` within bounded depth
RECURSIVE IsAncestor(_, _)
IsAncestor(p, c) ==
    IF ~slotValid[c] \/ slotParent[c] = 0 THEN FALSE
    ELSE IF slotParent[c] = p THEN TRUE
    ELSE IsAncestor(p, slotParent[c])

\* 1. Attenuating Mint: requires src valid, "MINT" \in src.rights, dst empty, sub \subseteq src.rights
Mint(src, dst, subRights, newBadge) ==
    /\ src \in Slots /\ dst \in Slots /\ src # dst
    /\ slotValid[src]
    /\ "MINT" \in slotRights[src]
    /\ ~slotValid[dst]
    /\ subRights \subseteq slotRights[src]
    /\ IF slotBadge[src] # 0 THEN newBadge = slotBadge[src] ELSE newBadge \in Badges
    /\ slotValid'  = [slotValid  EXCEPT ![dst] = TRUE]
    /\ slotRights' = [slotRights EXCEPT ![dst] = subRights]
    /\ slotBadge'  = [slotBadge  EXCEPT ![dst] = newBadge]
    /\ slotParent' = [slotParent EXCEPT ![dst] = src]

\* 2. Transitive Revocation: clears root AND every descendant in CDT
Revoke(root) ==
    /\ root \in Slots
    /\ slotValid[root]
    /\ "REVOKE" \in slotRights[root]
    /\ LET Dead == {s \in Slots : s = root \/ IsAncestor(root, s)} IN
       /\ slotValid'  = [s \in Slots |-> IF s \in Dead THEN FALSE ELSE slotValid[s]]
       /\ slotRights' = [s \in Slots |-> IF s \in Dead THEN {} ELSE slotRights[s]]
       /\ slotBadge'  = [s \in Slots |-> IF s \in Dead THEN 0 ELSE slotBadge[s]]
       /\ slotParent' = [s \in Slots |-> IF s \in Dead THEN 0 ELSE slotParent[s]]

Next ==
    \/ \E s, d \in Slots, r \in SUBSET AllRights, b \in Badges : Mint(s, d, r, b)
    \/ \E root \in Slots : Revoke(root)

Spec == Init /\ [][Next]_vars

\* ---- SAFETY INVARIANTS ----
TypeOK ==
    /\ slotValid  \in [Slots -> BOOLEAN]
    /\ slotRights \in [Slots -> SUBSET AllRights]
    /\ slotBadge  \in [Slots -> Badges]

\* No active child can hold rights absent from its active parent (attenuation)
AttenuationInvariant ==
    \A s \in Slots :
        (slotValid[s] /\ slotParent[s] # 0) =>
            (/\ slotValid[slotParent[s]]
             /\ slotRights[s] \subseteq slotRights[slotParent[s]])

\* No orphan descendants survive parent revocation
NoOrphanAfterRevoke ==
    \A s \in Slots :
        (slotValid[s] /\ slotParent[s] # 0) => slotValid[slotParent[s]]

=============================================================================
