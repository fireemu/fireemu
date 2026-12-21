---- MODULE RtdbTreeUpdate ----
\* The multipath update of the Realtime Database tree (native/rtdb/femu_rtdb_tree.c): the entries are applied to a
\* fork of the store, the values in the order they were given and the priorities after them, and the fork replaces
\* the live tree only when every step succeeded. CowSnapshotStore models the reference counts of the store underneath
\* and its named checkpoints; this model is about what the tree holds: a step that fails (memory ran out) leaves the
\* tree as it was, a committed update holds every entry, no node without children keeps a priority record, and the
\* saved before-state restores the tree exactly.
\*
\* The order of the values matters even though their paths are disjoint (deleting the last child of a node with a
\* priority and adding another child gives a node with or without the priority), so the entries are a sequence.
\*
\* The tree is two top-level locations, one of which has two children. A location's record is "none", a leaf, a leaf
\* with a priority, or the priority of a node with children (a node with children and no priority has no record).
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS
  MaxEntries, \* the largest update
  UseFork     \* TRUE: as implemented. FALSE: the steps write the live tree directly (the defect the fork prevents).

Locs == {"a", "ax", "ay", "b"}
Kids(l) == IF l = "a" THEN {"ax", "ay"} ELSE {}
HasParent(l) == l \in {"ax", "ay"}
Parent(l) == "a"
Recs == {"none", "leaf", "leafp", "kidsp"}
Empty == [l \in Locs |-> "none"]

\* The path of a location, and of its `.priority`.
PathOf(l) == CASE l = "a" -> <<"a">> [] l = "b" -> <<"b">> [] l = "ax" -> <<"a", "x">> [] l = "ay" -> <<"a", "y">>
ValueOps == {"set", "del"}
PrioOps == {"prio", "noprio"}
Entries == [loc : Locs, op : ValueOps \cup PrioOps]
EntryPath(e) == IF e.op \in PrioOps THEN Append(PathOf(e.loc), ".priority") ELSE PathOf(e.loc)
IsPrefix(p, q) == Len(p) <= Len(q) /\ \A i \in 1..Len(p) : p[i] = q[i]
Disjoint(es) == \A i \in 1..Len(es), j \in 1..Len(es) : i # j => ~IsPrefix(EntryPath(es[i]), EntryPath(es[j]))
IsValue(e) == e.op \in ValueOps
IsPrio(e) == e.op \in PrioOps

VARIABLES
  live,     \* the tree readers see
  fork,     \* the tree the update writes
  before,   \* the tree when the update began
  entries,  \* the entries of the update, as given
  pending,  \* the entries not applied yet, in the order they will be
  phase,    \* "idle" or "run"
  outcome   \* of the last update: "none", "failed" or "committed"

vars == <<live, fork, before, entries, pending, phase, outcome>>

HasBelow(s, l) == \E c \in Kids(l) : s[c] # "none"
Exists(s, l) == s[l] # "none" \/ HasBelow(s, l)
IsLeaf(s, l) == s[l] \in {"leaf", "leafp"}

\* The stored form: nothing lies below a leaf, and a priority record of a node with children has children.
Canonical(s) ==
  \A l \in Locs :
    /\ (IsLeaf(s, l) => ~HasBelow(s, l))
    /\ (s[l] = "kidsp" => HasBelow(s, l))

RemoveSubtree(s, l) == [x \in Locs |-> IF x = l \/ x \in Kids(l) THEN "none" ELSE s[x]]

\* `replace` (tree.rs:232) for a leaf written at `l` or a delete of `l`.
ApplyValue(s, e) ==
  LET l == e.loc
      p == Parent(l)
      underLeaf == HasParent(l) /\ IsLeaf(s, p)
  IN IF e.op = "set"
       THEN LET opened == IF underLeaf
                            THEN [s EXCEPT ![p] = IF s[p] = "leafp" THEN "kidsp" ELSE "none"]
                            ELSE s
            IN [RemoveSubtree(opened, l) EXCEPT ![l] = "leaf"]
       ELSE IF underLeaf \/ ~Exists(s, l)
              THEN s
              ELSE LET removed == RemoveSubtree(s, l)
                   IN IF HasParent(l) /\ ~HasBelow(removed, p)
                        THEN [removed EXCEPT ![p] = "none"]
                        ELSE removed

\* `Write::Priority` (tree.rs:190): only a node that exists carries a priority.
ApplyPrio(s, e) ==
  LET l == e.loc
  IN IF ~Exists(s, l) THEN s
     ELSE IF IsLeaf(s, l) THEN [s EXCEPT ![l] = IF e.op = "prio" THEN "leafp" ELSE "leaf"]
     ELSE [s EXCEPT ![l] = IF e.op = "prio" THEN "kidsp" ELSE "none"]

Apply(s, e) == IF IsValue(e) THEN ApplyValue(s, e) ELSE ApplyPrio(s, e)

\* The update as one step (tree.rs:128-135): the values as given, then the priorities.
RECURSIVE ApplyKind(_, _, _)
ApplyKind(s, es, prios) ==
  IF es = <<>> THEN s
  ELSE ApplyKind(IF IsPrio(Head(es)) = prios THEN Apply(s, Head(es)) ELSE s, Tail(es), prios)
Whole(s, es) == ApplyKind(ApplyKind(s, es, FALSE), es, TRUE)

Target == IF UseFork THEN fork ELSE live

Init ==
  /\ live = Empty /\ fork = Empty /\ before = Empty
  /\ entries = <<>> /\ pending = <<>>
  /\ phase = "idle" /\ outcome = "none"

\* Every entry is checked against the tree before the update: the paths are disjoint and a priority names a node
\* that exists. A refused update changes nothing, so it is not a step.
Begin(es) ==
  /\ phase = "idle"
  /\ Disjoint(es)
  /\ \A i \in 1..Len(es) : IsPrio(es[i]) => Exists(live, es[i].loc)
  /\ fork' = live /\ before' = live
  /\ entries' = es
  /\ pending' = SelectSeq(es, IsValue) \o SelectSeq(es, IsPrio)
  /\ phase' = "run" /\ outcome' = "none"
  /\ UNCHANGED live

\* The next entry is applied.
Step ==
  /\ phase = "run" /\ pending # <<>>
  /\ IF UseFork THEN fork' = Apply(fork, Head(pending)) /\ UNCHANGED live
                ELSE live' = Apply(live, Head(pending)) /\ UNCHANGED fork
  /\ pending' = Tail(pending)
  /\ UNCHANGED <<before, entries, phase, outcome>>

\* Memory runs out at any point: the fork is dropped.
Fail ==
  /\ phase = "run"
  /\ fork' = live
  /\ pending' = <<>> /\ phase' = "idle" /\ outcome' = "failed"
  /\ UNCHANGED <<live, before, entries>>

Commit ==
  /\ phase = "run" /\ pending = <<>>
  /\ live' = Target /\ fork' = Target
  /\ phase' = "idle" /\ outcome' = "committed"
  /\ UNCHANGED <<before, entries, pending>>

\* The before-state of a committed write is put back (`restore_scope`): the tree is exactly what it was.
Restore ==
  /\ phase = "idle" /\ outcome = "committed"
  /\ live' = before /\ fork' = before
  /\ outcome' = "none"
  /\ UNCHANGED <<before, entries, pending, phase>>

Updates == UNION {[1..n -> Entries] : n \in 1..MaxEntries}

Next ==
  \/ \E es \in Updates : Begin(es)
  \/ Step \/ Fail \/ Commit \/ Restore

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ live \in [Locs -> Recs] /\ fork \in [Locs -> Recs] /\ before \in [Locs -> Recs]
  /\ entries \in Updates \cup {<<>>} /\ Len(pending) <= Len(entries)
  /\ phase \in {"idle", "run"} /\ outcome \in {"none", "failed", "committed"}

\* Readers never see a half-applied update.
NoPartialState == phase = "run" => live = before
\* A failed update changed nothing.
FailedChangesNothing == outcome = "failed" => live = before
\* A committed update holds every entry: the values in the order given, then the priorities.
CommittedIsWhole == outcome = "committed" => live = Whole(before, entries)
\* No node without children keeps a priority, and nothing lies below a leaf.
StoredFormHolds == Canonical(live)
\* The update writes only its fork, and the fork is the tree again once the update is over.
ForkFollows == phase = "idle" => fork = live
====
