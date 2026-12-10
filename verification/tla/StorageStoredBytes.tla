---------------------------- MODULE StorageStoredBytes ----------------------------
(* `storage.maxStoredBytes` (native/services/femu_storage_quota.c, femu_storage.c `se_stored_bytes_admit`,
   `se_session_rollback`; reference core-storage `store.rs` `check_stored_bytes`, `upload_chunk`, `rollback_upload`).

   Writers, deletes, a versioned bucket's archive and a resumable session interleave. Each request is one step: the
   server is a single-threaded event loop and a write checks the bound and changes the store within one request
   (`Split` models the check and the commit as separate steps another writer can come between). A write may run out of
   memory after it was checked and leave the store as it was. The count the bound is checked against is read from the
   store itself (`KeepCounter` models a count kept beside the store and charged when the write is checked, before it
   can fail). A finalizing chunk the bound refuses is taken back (`NoRollback` keeps it).

   Invariants: the store never holds more than the bound (it starts within it), the count always equals what the
   store holds, and a refused finalizing chunk leaves the session at the offset it had before the chunk. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Names, MaxSize, Limit, Split, KeepCounter, NoRollback

Writers == {"w1", "w2"}
Sizes == 0..MaxSize
None == <<>>
NoRefusal == MaxSize + 1

VARIABLES
  present,   \* the live objects
  size,      \* each live object's size
  noncurrent,\* bytes of noncurrent generations (a versioned bucket's archive)
  versioned, \* whether the bucket keeps replaced generations
  counter,   \* the count the bound is checked against
  pending,   \* Split: a writer's checked write [name, size] not yet committed, or None
  recv,      \* bytes the resumable session holds
  open,      \* whether the session is receiving
  refused    \* the session's offset before the last finalizing chunk the bound refused, or NoRefusal

vars == <<present, size, noncurrent, versioned, counter, pending, recv, open, refused>>

RECURSIVE SumOver(_, _)
SumOver(S, f) == IF S = {} THEN 0 ELSE LET x == CHOOSE y \in S : TRUE IN f[x] + SumOver(S \ {x}, f)

Stored(p, s, nc) == SumOver(p, s) + nc
Total == Stored(present, size, noncurrent)

\* `femu_storage_quota_admits`.
Admits(stored, freed, sz) == sz <= freed \/ (IF stored > freed THEN stored - freed ELSE 0) + sz <= Limit

\* The bytes a new generation of `n` frees: the live one, unless the bucket keeps it.
Freed(n) == IF n \in present /\ ~versioned THEN size[n] ELSE 0

\* The store after a new generation of `n` with `sz` bytes.
PutPresent(n) == present \cup {n}
PutSize(n, sz) == [size EXCEPT ![n] = sz]
PutNoncurrent(n) == IF n \in present /\ versioned THEN noncurrent + size[n] ELSE noncurrent

\* The count after a step that left the store as `p, s, nc`, unless the count is kept beside the store.
Recount(p, s, nc) == counter' = Stored(p, s, nc)

Init ==
  /\ present = {}
  /\ size = [n \in Names |-> 0]
  /\ noncurrent = 0
  /\ versioned \in BOOLEAN
  /\ counter = 0
  /\ pending = [w \in Writers |-> None]
  /\ recv = 0
  /\ open = TRUE
  /\ refused = NoRefusal

(* A whole write within one request: checked against the count, then committed or (out of memory) dropped. *)
Write(n, sz) ==
  /\ ~Split
  /\ \E fails \in BOOLEAN :
       IF Admits(counter, Freed(n), sz)
       THEN IF fails
            THEN /\ UNCHANGED <<present, size, noncurrent>>
                 /\ IF KeepCounter THEN counter' = (counter - Freed(n)) + sz ELSE UNCHANGED counter
            ELSE /\ present' = PutPresent(n) /\ size' = PutSize(n, sz) /\ noncurrent' = PutNoncurrent(n)
                 /\ IF KeepCounter THEN counter' = (counter - Freed(n)) + sz
                    ELSE Recount(PutPresent(n), PutSize(n, sz), PutNoncurrent(n))
       ELSE UNCHANGED <<present, size, noncurrent, counter>>
  /\ refused' = NoRefusal
  /\ UNCHANGED <<versioned, pending, recv, open>>

(* Split: the check, and later the commit of what was checked. *)
Check(w, n, sz) ==
  /\ Split /\ pending[w] = None
  /\ Admits(counter, Freed(n), sz)
  /\ pending' = [pending EXCEPT ![w] = <<n, sz>>]
  /\ UNCHANGED <<present, size, noncurrent, versioned, counter, recv, open, refused>>

Commit(w) ==
  /\ Split /\ pending[w] # None
  /\ LET n == pending[w][1]
         sz == pending[w][2]
     IN /\ present' = PutPresent(n) /\ size' = PutSize(n, sz) /\ noncurrent' = PutNoncurrent(n)
        /\ Recount(PutPresent(n), PutSize(n, sz), PutNoncurrent(n))
  /\ pending' = [pending EXCEPT ![w] = None]
  /\ refused' = NoRefusal
  /\ UNCHANGED <<versioned, recv, open>>

(* A delete: archived in a versioned bucket (nothing freed), removed otherwise. *)
Delete(n) ==
  /\ n \in present
  /\ present' = present \ {n}
  /\ noncurrent' = IF versioned THEN noncurrent + size[n] ELSE noncurrent
  /\ IF KeepCounter THEN counter' = counter - (IF versioned THEN 0 ELSE size[n])
     ELSE Recount(present \ {n}, size, IF versioned THEN noncurrent + size[n] ELSE noncurrent)
  /\ refused' = NoRefusal
  /\ UNCHANGED <<size, versioned, pending, recv, open>>

(* Deleting the noncurrent generations for good frees them. *)
DropNoncurrent ==
  /\ noncurrent > 0
  /\ noncurrent' = 0
  /\ IF KeepCounter THEN counter' = counter - noncurrent ELSE Recount(present, size, 0)
  /\ refused' = NoRefusal
  /\ UNCHANGED <<present, size, versioned, pending, recv, open>>

(* A chunk that does not finish the upload. *)
Chunk(c) ==
  /\ open /\ c > 0 /\ recv + c <= MaxSize
  /\ recv' = recv + c
  /\ refused' = NoRefusal
  /\ UNCHANGED <<present, size, noncurrent, versioned, counter, pending, open>>

(* A finalizing chunk of `c` bytes (0: finalize only) for object `n`: published when the bound admits the whole
   object, taken back otherwise. *)
FinalChunk(n, c) ==
  /\ ~Split /\ open /\ recv + c <= MaxSize
  /\ LET whole == recv + c IN
       IF Admits(counter, Freed(n), whole)
       THEN /\ present' = PutPresent(n) /\ size' = PutSize(n, whole) /\ noncurrent' = PutNoncurrent(n)
            /\ IF KeepCounter THEN counter' = (counter - Freed(n)) + whole
               ELSE Recount(PutPresent(n), PutSize(n, whole), PutNoncurrent(n))
            /\ open' = FALSE /\ recv' = whole /\ refused' = NoRefusal
       ELSE /\ recv' = IF NoRollback THEN whole ELSE recv
            /\ refused' = recv
            /\ UNCHANGED <<present, size, noncurrent, counter, open>>
  /\ UNCHANGED <<versioned, pending>>

(* A new session once the last one finished. *)
Reopen ==
  /\ ~open
  /\ open' = TRUE /\ recv' = 0 /\ refused' = NoRefusal
  /\ UNCHANGED <<present, size, noncurrent, versioned, counter, pending>>

Next ==
  \/ \E n \in Names, sz \in Sizes : Write(n, sz)
  \/ \E w \in Writers, n \in Names, sz \in Sizes : Check(w, n, sz)
  \/ \E w \in Writers : Commit(w)
  \/ \E n \in Names : Delete(n)
  \/ DropNoncurrent
  \/ \E c \in 0..MaxSize : Chunk(c)
  \/ \E n \in Names, c \in 0..MaxSize : FinalChunk(n, c)
  \/ Reopen
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ present \subseteq Names
  /\ size \in [Names -> Sizes]
  /\ noncurrent \in Nat
  /\ recv \in 0..MaxSize
  /\ refused \in 0..NoRefusal

\* The store never holds more than the bound.
WithinBound == Total <= Limit

\* The count the bound is checked against is what the store holds.
CountMatches == counter = Total

\* A refused finalizing chunk leaves the session where it was before the chunk.
RefusalKeepsOffset == refused # NoRefusal => recv = refused

\* Keeps the buggy variants' state space finite.
Bounded == Total <= Limit + MaxSize /\ counter <= Limit + 2 * MaxSize
=============================================================================
