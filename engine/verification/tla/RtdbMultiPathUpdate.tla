------------------------- MODULE RtdbMultiPathUpdate -------------------------
(* One multi-path update of the Realtime Database (REST PATCH; native/rtdb/femu_rtdb_rest.c handle_patch,
   native/rtdb/femu_rtdb_tree.c femu_rtdb_tree_update_parsed; reference fireemu-core-database tree.rs `update`,
   `check_disjoint`).
   - The entries' paths are checked first: they are sorted (a path before its descendants) and neighbours compared, so
     a path equal to or above another refuses the whole update.
   - Then every entry is written, in the order sent, into a fork of the tree (a copy-on-write view). Any entry may fail
     (a value the tree refuses, a priority on an absent node, memory running out): the fork is dropped.
   - Only when every entry was written is the fork published as the tree, in one step.
   - Requests are served one at a time on the reactor: another write (Put) only runs between updates.
   Locations are the paths of one or two keys over {x, y}; a value is written at every leaf below its location (a
   null deletes). The tree is its four leaves.
   Variants: no_fork (each entry is written to the tree itself, the old way of a write applied in place),
   no_sort (neighbours are compared in the order sent, without sorting: a, b, a/x passes). *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS UseFork, SortBeforeCheck, MaxEntries

VARIABLES db, fork, entries, failAt, i, phase, pre

vars == <<db, fork, entries, failAt, i, phase, pre>>

Keys == {"x", "y"}
Leaves == {<<a, b>> : a \in Keys, b \in Keys}
Locs == {<<a>> : a \in Keys} \cup Leaves
Vals == {"v1", "v2", "null"}
Phases == {"idle", "check", "apply", "publish", "done", "refused", "failed"}

IsPrefix(p, q) == Len(p) <= Len(q) /\ SubSeq(q, 1, Len(p)) = p

(* The order of paths as sequences of keys, x before y, a path before its descendants. *)
KeyLess(a, b) == a = "x" /\ b = "y"
PathLess(p, q) ==
  \/ /\ Len(p) < Len(q) /\ IsPrefix(p, q)
  \/ \E k \in 1..Len(p) :
       /\ k <= Len(q)
       /\ SubSeq(p, 1, k - 1) = SubSeq(q, 1, k - 1)
       /\ KeyLess(p[k], q[k])
PathLeq(p, q) == p = q \/ PathLess(p, q)

Write(t, e) == [l \in Leaves |-> IF IsPrefix(e[1], l) THEN e[2] ELSE t[l]]

EntrySeqs == UNION {[1..n -> Locs \X Vals] : n \in 1..MaxEntries}

(* Two entries overlap when one's path equals or contains the other's. *)
Overlaps(es) == \E a, b \in 1..Len(es) : a # b /\ IsPrefix(es[a][1], es[b][1])

(* The sorted order of the entries' paths: a permutation whose paths are in order. *)
Perms(n) == {f \in [1..n -> 1..n] : \A a, b \in 1..n : a # b => f[a] # f[b]}
SortedPaths(es) ==
  LET n == Len(es)
      ok(f) == \A a \in 1..n - 1 : PathLeq(es[f[a]][1], es[f[a + 1]][1])
      f == CHOOSE g \in Perms(n) : ok(g)
  IN [k \in 1..n |-> es[f[k]][1]]
SentPaths(es) == [k \in 1..Len(es) |-> es[k][1]]

(* The check as the implementation makes it: neighbours compared. *)
NeighbourOverlap(ps) == \E k \in 1..Len(ps) - 1 : IsPrefix(ps[k], ps[k + 1])
Refused(es) == NeighbourOverlap(IF SortBeforeCheck THEN SortedPaths(es) ELSE SentPaths(es))

(* What a whole update writes: every leaf under one entry's location takes that entry's value. Defined for disjoint
   entries, where at most one entry covers a leaf. *)
Applied(t, es) ==
  [l \in Leaves |-> IF \E k \in 1..Len(es) : IsPrefix(es[k][1], l)
                    THEN (CHOOSE e \in {es[k] : k \in 1..Len(es)} : IsPrefix(e[1], l))[2]
                    ELSE t[l]]

TypeOK ==
  /\ db \in [Leaves -> Vals] /\ fork \in [Leaves -> Vals] /\ pre \in [Leaves -> Vals]
  /\ phase \in Phases
  /\ i \in 1..MaxEntries + 1
  /\ failAt \in 0..MaxEntries

Init ==
  /\ db \in [Leaves -> Vals]
  /\ fork = db /\ pre = db
  /\ entries = <<>> /\ failAt = 0 /\ i = 1
  /\ phase = "idle"

(* A request arrives: its entries and the step at which it fails (0: none). *)
Start ==
  /\ phase = "idle"
  /\ \E es \in EntrySeqs, f \in 0..MaxEntries :
       /\ f <= Len(es)
       /\ entries' = es /\ failAt' = f
  /\ pre' = db /\ fork' = db /\ i' = 1 /\ phase' = "check"
  /\ UNCHANGED db

Check ==
  /\ phase = "check"
  /\ phase' = IF Refused(entries) THEN "refused" ELSE "apply"
  /\ UNCHANGED <<db, fork, entries, failAt, i, pre>>

ApplyOne ==
  /\ phase = "apply"
  /\ IF i = failAt
       THEN /\ phase' = "failed" /\ UNCHANGED <<db, fork, i>>
       ELSE /\ IF UseFork THEN /\ fork' = Write(fork, entries[i]) /\ UNCHANGED db
                          ELSE /\ db' = Write(db, entries[i]) /\ fork' = Write(fork, entries[i])
            /\ i' = i + 1
            /\ phase' = IF i = Len(entries) THEN "publish" ELSE "apply"
  /\ UNCHANGED <<entries, failAt, pre>>

Publish ==
  /\ phase = "publish"
  /\ db' = fork /\ phase' = "done"
  /\ UNCHANGED <<fork, entries, failAt, i, pre>>

(* The answer is sent; the next request may come. *)
Finish ==
  /\ phase \in {"done", "refused", "failed"}
  /\ phase' = "idle" /\ entries' = <<>> /\ failAt' = 0 /\ i' = 1
  /\ fork' = db /\ pre' = db
  /\ UNCHANGED db

(* Another request's write, between updates (one request at a time). *)
Put ==
  /\ phase = "idle"
  /\ \E l \in Leaves, v \in Vals : db' = [db EXCEPT ![l] = v]
  /\ fork' = db' /\ pre' = db'
  /\ UNCHANGED <<entries, failAt, i, phase>>

Next == Start \/ Check \/ ApplyOne \/ Publish \/ Finish \/ Put \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* Whoever reads the tree while an update runs sees it before the update, or after the whole of it. *)
AllOrNothing ==
  phase \in {"check", "apply", "publish", "refused", "failed"} => db = pre

(* An update that was refused or failed changed nothing; one that was done wrote every entry. *)
Outcome ==
  /\ phase \in {"refused", "failed"} => db = pre
  /\ phase = "done" => db = Applied(pre, entries)

(* Overlapping entries never reach the tree: a done update had disjoint paths. *)
NoOverlapWritten == phase \in {"apply", "publish", "done"} => ~Overlaps(entries)

=============================================================================
