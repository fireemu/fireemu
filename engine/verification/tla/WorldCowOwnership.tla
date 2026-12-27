------------------------- MODULE WorldCowOwnership -------------------------
(* Concurrent Copy-on-Write B+Tree ownership, reference counting, and weight cache model
   (native/base/femu_ref.h, native/store/femu_cow_btree.c).

   Models two threads operating on a 2-level CoW tree (parent internal node -> leaf node).
   A thread may:
     - Fork the shared root from thread 1 to thread 2 (retain parent).
     - Perform a shallow clone of a shared parent (retaining its child, then releasing the old parent).
     - Check exclusive ownership top-down (parent refs == 1 THEN leaf refs == 1) to update the leaf
       in place, clearing its cached weight; or CoW-copy when shared.
     - Compute and cache the weight of an immutable or owned node.
     - Release its tree (atomic fetch_sub == 1 decides the sole freer).

   Negative switches verify that:
     - CheckLeafOnly: checking only leaf.refs == 1 without confirming parent exclusivity first
       allows in-place mutation of a leaf that another thread still reaches via a shared parent
       (or via a concurrent shallow clone of that parent).
     - DecrementThenRead: splitting decrement and zero-check allows double free.
     - KeepWeight: forgetting to invalidate cachedWeight on in-place leaf update breaks
       WeightMatchesContents. *)
EXTENDS Naturals, FiniteSets

CONSTANTS CheckLeafOnly,
          DecrementThenRead,
          KeepWeight

Threads == {1, 2}
ParentNodes == {1, 2, 3}
LeafNodes == {4, 5, 6}
AllNodes == ParentNodes \cup LeafNodes
NoNode == 0
Values == {1, 2}

VARIABLES root,           (* [t \in Threads -> ParentNodes \cup {NoNode}] *)
          child,          (* [p \in ParentNodes -> LeafNodes \cup {NoNode}] *)
          refs,           (* [n \in AllNodes -> Nat] *)
          val,            (* [l \in LeafNodes -> Values] *)
          cachedWeight,   (* [l \in LeafNodes -> {0} \cup Values] 0 = uncached *)
          expected,       (* [t \in Threads -> Values \cup {0}] ghost *)
          freeCount,      (* [n \in AllNodes -> Nat] how many times freed *)
          decPending,     (* [t \in Threads -> AllNodes \cup {NoNode}] for DecrementThenRead *)
          cloning,        (* [t \in Threads -> ParentNodes \cup {NoNode}] staged shallow-clone new parent *)
          leafCheck       (* [t \in Threads -> LeafNodes \cup {NoNode}] staged leaf after leaf-only check *)

vars == <<root, child, refs, val, cachedWeight, expected, freeCount, decPending, cloning, leafCheck>>

Init ==
  /\ root = [t \in Threads |-> IF t = 1 THEN 1 ELSE NoNode]
  /\ child = [p \in ParentNodes |-> IF p = 1 THEN 4 ELSE NoNode]
  /\ refs = [n \in AllNodes |-> IF n \in {1, 4} THEN 1 ELSE 0]
  /\ val = [l \in LeafNodes |-> 1]
  /\ cachedWeight = [l \in LeafNodes |-> 0]
  /\ expected = [t \in Threads |-> IF t = 1 THEN 1 ELSE 0]
  /\ freeCount = [n \in AllNodes |-> 0]
  /\ decPending = [t \in Threads |-> NoNode]
  /\ cloning = [t \in Threads |-> NoNode]
  /\ leafCheck = [t \in Threads |-> NoNode]

FreeParent == {p \in ParentNodes : refs[p] = 0 /\ freeCount[p] = 0}
FreeLeaf == {l \in LeafNodes : refs[l] = 0 /\ freeCount[l] = 0}

(* Thread 2 forks Thread 1's root (O(1) retain of root parent). *)
ForkToTwo ==
  /\ root[1] # NoNode /\ root[2] = NoNode
  /\ decPending[2] = NoNode /\ cloning[2] = NoNode /\ leafCheck[2] = NoNode
  /\ root' = [root EXCEPT ![2] = root[1]]
  /\ refs' = [refs EXCEPT ![root[1]] = @ + 1]
  /\ expected' = [expected EXCEPT ![2] = expected[1]]
  /\ UNCHANGED <<child, val, cachedWeight, freeCount, decPending, cloning, leafCheck>>

(* Thread t caches the weight of its current leaf. *)
CacheWeight(t) ==
  /\ root[t] # NoNode
  /\ LET l == child[root[t]] IN
     /\ l # NoNode
     /\ cachedWeight[l] = 0
     /\ cachedWeight' = [cachedWeight EXCEPT ![l] = val[l]]
  /\ UNCHANGED <<root, child, refs, val, expected, freeCount, decPending, cloning, leafCheck>>

(* Thread t starts a shallow clone of its shared parent (sibling branch update):
   allocates new parent pNew, retains child l, then later releases old parent. *)
BeginShallowClone(t) ==
  /\ root[t] # NoNode /\ cloning[t] = NoNode /\ decPending[t] = NoNode /\ leafCheck[t] = NoNode
  /\ refs[root[t]] > 1
  /\ \E pNew \in FreeParent :
       LET l == child[root[t]] IN
       /\ child' = [child EXCEPT ![pNew] = l]
       /\ refs' = [refs EXCEPT ![pNew] = 1, ![l] = @ + 1]
       /\ cloning' = [cloning EXCEPT ![t] = pNew]
  /\ UNCHANGED <<root, val, cachedWeight, expected, freeCount, decPending, leafCheck>>

FinishShallowClone(t) ==
  /\ cloning[t] # NoNode
  /\ LET pOld == root[t]
         pNew == cloning[t] IN
     /\ root' = [root EXCEPT ![t] = pNew]
     /\ refs' = [refs EXCEPT ![pOld] = @ - 1]
     /\ freeCount' = IF refs[pOld] = 1 THEN [freeCount EXCEPT ![pOld] = @ + 1] ELSE freeCount
     /\ cloning' = [cloning EXCEPT ![t] = NoNode]
  /\ UNCHANGED <<child, val, cachedWeight, expected, decPending, leafCheck>>

(* Correct top-down exclusive check: parent refs == 1 AND leaf refs == 1, then in-place write. *)
InPlaceWriteTopDown(t, v) ==
  /\ ~CheckLeafOnly
  /\ root[t] # NoNode /\ cloning[t] = NoNode /\ decPending[t] = NoNode /\ leafCheck[t] = NoNode
  /\ LET p == root[t]
         l == child[p] IN
     /\ refs[p] = 1 /\ refs[l] = 1
     /\ val[l] # v
     /\ val' = [val EXCEPT ![l] = v]
     /\ cachedWeight' = IF KeepWeight THEN cachedWeight ELSE [cachedWeight EXCEPT ![l] = 0]
     /\ expected' = [expected EXCEPT ![t] = v]
  /\ UNCHANGED <<root, child, refs, freeCount, decPending, cloning, leafCheck>>

(* Buggy leaf-only check (CheckLeafOnly): observes leaf.refs == 1 before parent exclusivity,
   then writes leaf in place even if another thread shares or cloned the parent. *)
BugObserveLeafOnly(t) ==
  /\ CheckLeafOnly
  /\ root[t] # NoNode /\ leafCheck[t] = NoNode /\ cloning[t] = NoNode /\ decPending[t] = NoNode
  /\ LET l == child[root[t]] IN
     /\ refs[l] = 1
     /\ leafCheck' = [leafCheck EXCEPT ![t] = l]
  /\ UNCHANGED <<root, child, refs, val, cachedWeight, expected, freeCount, decPending, cloning>>

BugWriteLeafOnly(t, v) ==
  /\ CheckLeafOnly
  /\ leafCheck[t] # NoNode
  /\ LET l == leafCheck[t] IN
     /\ val[l] # v
     /\ val' = [val EXCEPT ![l] = v]
     /\ cachedWeight' = IF KeepWeight THEN cachedWeight ELSE [cachedWeight EXCEPT ![l] = 0]
     /\ expected' = [expected EXCEPT ![t] = v]
     /\ leafCheck' = [leafCheck EXCEPT ![t] = NoNode]
  /\ UNCHANGED <<root, child, refs, freeCount, decPending, cloning>>

(* CoW write: allocates fresh leaf and parent, switches root, releases old parent. *)
CowWrite(t, v) ==
  /\ root[t] # NoNode /\ cloning[t] = NoNode /\ decPending[t] = NoNode /\ leafCheck[t] = NoNode
  /\ LET pOld == root[t]
         lOld == child[pOld] IN
     /\ val[lOld] # v
     /\ (refs[pOld] > 1 \/ refs[lOld] > 1)
     /\ \E pNew \in FreeParent, lNew \in FreeLeaf :
          /\ root' = [root EXCEPT ![t] = pNew]
          /\ child' = [child EXCEPT ![pNew] = lNew]
          /\ val' = [val EXCEPT ![lNew] = v]
          /\ cachedWeight' = [cachedWeight EXCEPT ![lNew] = 0]
          /\ expected' = [expected EXCEPT ![t] = v]
          /\ IF refs[pOld] = 1
               THEN /\ refs' = [refs EXCEPT ![pNew] = 1, ![lNew] = 1, ![pOld] = 0, ![lOld] = @ - 1]
                    /\ freeCount' = [freeCount EXCEPT ![pOld] = @ + 1,
                                                       ![lOld] = IF refs[lOld] = 1 THEN @ + 1 ELSE @]
               ELSE /\ refs' = [refs EXCEPT ![pNew] = 1, ![lNew] = 1, ![pOld] = @ - 1]
                    /\ freeCount' = freeCount
  /\ UNCHANGED <<decPending, cloning, leafCheck>>

(* Atomic release of thread t's root (normal mode). *)
ReleaseAtomic(t) ==
  /\ ~DecrementThenRead
  /\ root[t] # NoNode /\ cloning[t] = NoNode /\ decPending[t] = NoNode /\ leafCheck[t] = NoNode
  /\ LET p == root[t]
         l == child[p] IN
     /\ root' = [root EXCEPT ![t] = NoNode]
     /\ expected' = [expected EXCEPT ![t] = 0]
     /\ IF refs[p] = 1
          THEN /\ refs' = [refs EXCEPT ![p] = 0, ![l] = @ - 1]
               /\ freeCount' = [freeCount EXCEPT ![p] = @ + 1,
                                                  ![l] = IF refs[l] = 1 THEN @ + 1 ELSE @]
          ELSE /\ refs' = [refs EXCEPT ![p] = @ - 1]
               /\ freeCount' = freeCount
  /\ UNCHANGED <<child, val, cachedWeight, decPending, cloning, leafCheck>>

(* Buggy non-atomic release (DecrementThenRead): decrements refs first, reads refs == 0 in a second step. *)
BugReleaseDec(t) ==
  /\ DecrementThenRead
  /\ root[t] # NoNode /\ decPending[t] = NoNode /\ cloning[t] = NoNode /\ leafCheck[t] = NoNode
  /\ LET p == root[t] IN
     /\ root' = [root EXCEPT ![t] = NoNode]
     /\ expected' = [expected EXCEPT ![t] = 0]
     /\ refs' = [refs EXCEPT ![p] = @ - 1]
     /\ decPending' = [decPending EXCEPT ![t] = p]
  /\ UNCHANGED <<child, val, cachedWeight, freeCount, cloning, leafCheck>>

BugReleaseCheckZero(t) ==
  /\ DecrementThenRead
  /\ decPending[t] # NoNode
  /\ LET p == decPending[t] IN
     /\ freeCount' = IF refs[p] = 0 THEN [freeCount EXCEPT ![p] = @ + 1] ELSE freeCount
     /\ decPending' = [decPending EXCEPT ![t] = NoNode]
  /\ UNCHANGED <<root, child, refs, val, cachedWeight, expected, cloning, leafCheck>>

Done ==
  /\ \A t \in Threads : root[t] = NoNode /\ decPending[t] = NoNode /\ cloning[t] = NoNode /\ leafCheck[t] = NoNode
  /\ UNCHANGED vars

Next ==
  \/ Done
  \/ ForkToTwo
  \/ \E t \in Threads :
       \/ CacheWeight(t)
       \/ BeginShallowClone(t)
       \/ FinishShallowClone(t)
       \/ BugObserveLeafOnly(t)
       \/ ReleaseAtomic(t)
       \/ BugReleaseDec(t)
       \/ BugReleaseCheckZero(t)
       \/ \E v \in Values :
            \/ InPlaceWriteTopDown(t, v)
            \/ BugWriteLeafOnly(t, v)
            \/ CowWrite(t, v)

Spec == Init /\ [][Next]_vars

(* --- Safety Invariants --- *)

(* Every live thread sees exactly its own expected value (isolation / exclusive writer). *)
WriterIsExclusive ==
  \A t \in Threads : root[t] # NoNode => val[child[root[t]]] = expected[t]

(* No node is freed more than once. *)
FreedOnce ==
  \A n \in AllNodes : freeCount[n] <= 1

(* Any cached weight on a live leaf equals its current value. *)
WeightMatchesContents ==
  \A t \in Threads :
    root[t] # NoNode =>
      LET l == child[root[t]] IN
      cachedWeight[l] = 0 \/ cachedWeight[l] = val[l]

=============================================================================
