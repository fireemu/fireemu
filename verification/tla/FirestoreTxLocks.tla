-------------------------- MODULE FirestoreTxLocks --------------------------
EXTENDS Naturals, FiniteSets

(* Pessimistic read locks of Firestore read-write transactions, as the reference
   emulator profile runs them (store.rs check_contention, local.rs
   retry_on_contention, DEFAULT_CONTENTION_WAIT):

   - every document an active read-write transaction read is locked until that
     transaction ends (commit, rollback, expiry, deadlock abort, reset/restore);
   - a write that touches a locked document (outside a transaction, or another
     transaction's commit) is not applied: the request waits, without blocking
     the event loop, and is attempted again after a release or a poll, until a
     wall-clock bound, where it is answered ABORTED;
   - a transaction whose commit runs into the locks of a holder that is itself
     waiting on the requester's locks forms a deadlock: the younger of the two
     is aborted (retryable), which releases its locks;
   - a waiting request whose connection drops, or whose wait times out, leaves
     no wait record behind.

   A transaction pins its read snapshot at its first read (femu_services.c
   tx_touch_for_read), so the commit still validates what it read against the
   store (the optimistic check the C implementation already had).

   `Variant` selects the behavior checked:
     "fixed"        the implementation;
     "optimistic"   the behavior before this change: writes ignore the locks;
     "no_cancel"    a dropped waiting request keeps its wait record;
     "no_deadlock"  commits never look for a lock cycle.
   Only "fixed" satisfies every invariant (see FirestoreTxLocks*.cfg). *)

CONSTANTS Keys, Txs, MaxVer, MaxResets, Variant

ASSUME Txs \subseteq Nat
ASSUME Variant \in {"fixed", "optimistic", "no_cancel", "no_deadlock"}

ReqStates == {"none", "waiting", "ok", "aborted", "dropped"}

VARIABLES
  ver,          \* [Keys -> 0..MaxVer]: committed version of each document
  txState,      \* [Txs -> {"idle", "active", "committed", "aborted"}]
  pinned,       \* [Txs -> BOOLEAN]: the read snapshot has been taken
  snap,         \* [Txs -> [Keys -> 0..MaxVer]]: the pinned snapshot
  readSet,      \* [Txs -> SUBSET Keys]: the read locks the transaction holds
  readVer,      \* [Txs -> [Keys -> 0..MaxVer]]: the version each read saw
  commitReq,    \* [Txs -> ReqStates]: the transaction's Commit request
  commitW,      \* [Txs -> SUBSET Keys]: the documents that Commit writes
  waitRec,      \* [Txs -> SUBSET Keys]: recorded writes of a commit waiting on another's locks
  victim,       \* [Txs -> BOOLEAN]: aborted to break a deadlock
  oobReq,       \* ReqStates: one write outside any transaction
  oobKey,       \* Keys: the document it writes
  resets,       \* 0..MaxResets: reset / snapshot restore count
  \* History variables for the safety properties
  lockBroken,   \* a document read by an active transaction changed under it
  wroteBy       \* SUBSET Txs: transactions whose writes were applied

vars == <<ver, txState, pinned, snap, readSet, readVer, commitReq, commitW, waitRec,
          victim, oobReq, oobKey, resets, lockBroken, wroteBy>>

ZeroMap == [k \in Keys |-> 0]

Init ==
  /\ ver = ZeroMap
  /\ txState = [t \in Txs |-> "idle"]
  /\ pinned = [t \in Txs |-> FALSE]
  /\ snap = [t \in Txs |-> ZeroMap]
  /\ readSet = [t \in Txs |-> {}]
  /\ readVer = [t \in Txs |-> ZeroMap]
  /\ commitReq = [t \in Txs |-> "none"]
  /\ commitW = [t \in Txs |-> {}]
  /\ waitRec = [t \in Txs |-> {}]
  /\ victim = [t \in Txs |-> FALSE]
  /\ oobReq = "none"
  /\ oobKey \in Keys
  /\ resets = 0
  /\ lockBroken = FALSE
  /\ wroteBy = {}

Active(t) == txState[t] = "active"

\* The active read-write transactions other than `own` whose locks cover `w`.
Holders(w, own) == {h \in Txs : h # own /\ Active(h) /\ readSet[h] \cap w # {}}

\* Applying writes bumps each written document's version (bounded for TLC).
Bump(w) == [k \in Keys |-> IF k \in w THEN (IF ver[k] < MaxVer THEN ver[k] + 1 ELSE 0) ELSE ver[k]]

\* Whether applying `w` (by `writer`, 0 = outside a transaction) changes a document an active
\* transaction other than the writer read.
BreaksLock(w, writer) == \E h \in Txs : h # writer /\ Active(h) /\ readSet[h] \cap w # {}

Begin(t) ==
  /\ txState[t] = "idle"
  /\ txState' = [txState EXCEPT ![t] = "active"]
  /\ UNCHANGED <<ver, pinned, snap, readSet, readVer, commitReq, commitW, waitRec, victim,
                 oobReq, oobKey, resets, lockBroken, wroteBy>>

\* A read in the transaction: pins the snapshot at the first read and locks the document.
Read(t, k) ==
  /\ Active(t)
  /\ commitReq[t] = "none"
  /\ k \notin readSet[t]
  /\ LET s == IF pinned[t] THEN snap[t] ELSE ver IN
       /\ pinned' = [pinned EXCEPT ![t] = TRUE]
       /\ snap' = [snap EXCEPT ![t] = s]
       /\ readSet' = [readSet EXCEPT ![t] = @ \cup {k}]
       /\ readVer' = [readVer EXCEPT ![t][k] = s[k]]
  /\ UNCHANGED <<ver, txState, commitReq, commitW, waitRec, victim, oobReq, oobKey, resets,
                 lockBroken, wroteBy>>

\* A transaction ends without writing: rollback, or its idle or lifetime budget runs out.
Finish(t) ==
  /\ Active(t)
  /\ txState' = [txState EXCEPT ![t] = "aborted"]
  /\ readSet' = [readSet EXCEPT ![t] = {}]
  /\ waitRec' = [waitRec EXCEPT ![t] = {}]
  /\ UNCHANGED <<ver, pinned, snap, readVer, commitReq, commitW, victim, oobReq, oobKey,
                 resets, lockBroken, wroteBy>>

\* One attempt of transaction t's Commit (on arrival, and on every retry while it waits).
CommitAttempt(t, w) ==
  LET stale == \E k \in readSet[t] : ver[k] # readVer[t][k]
      hs == IF Variant = "optimistic" THEN {} ELSE Holders(w, t)
      cyc == IF Variant = "no_deadlock" THEN {} ELSE {h \in hs : waitRec[h] \cap readSet[t] # {}}
      rest == hs \ cyc
  IN
  IF ~Active(t) THEN
    \* Finished meanwhile (expired, rolled back, reset, or a deadlock victim): ABORTED.
    /\ commitReq' = [commitReq EXCEPT ![t] = "aborted"]
    /\ waitRec' = [waitRec EXCEPT ![t] = {}]
    /\ UNCHANGED <<ver, txState, readSet, victim, lockBroken, wroteBy>>
  ELSE IF stale THEN
    \* The optimistic validation of the pinned snapshot: ABORTED, nothing written.
    /\ txState' = [txState EXCEPT ![t] = "aborted"]
    /\ readSet' = [readSet EXCEPT ![t] = {}]
    /\ waitRec' = [waitRec EXCEPT ![t] = {}]
    /\ commitReq' = [commitReq EXCEPT ![t] = "aborted"]
    /\ UNCHANGED <<ver, victim, lockBroken, wroteBy>>
  ELSE IF \E h \in cyc : h < t THEN
    \* A cycle with an older holder: the requester is the younger, so it is aborted.
    /\ txState' = [txState EXCEPT ![t] = "aborted"]
    /\ victim' = [victim EXCEPT ![t] = TRUE]
    /\ readSet' = [readSet EXCEPT ![t] = {}]
    /\ waitRec' = [waitRec EXCEPT ![t] = {}]
    /\ commitReq' = [commitReq EXCEPT ![t] = "aborted"]
    /\ UNCHANGED <<ver, lockBroken, wroteBy>>
  ELSE IF rest = {} THEN
    \* No live holder left (younger cycle members are aborted first): the commit applies.
    /\ ver' = Bump(w)
    /\ txState' = [h \in Txs |-> IF h = t THEN "committed"
                                ELSE IF h \in cyc THEN "aborted" ELSE txState[h]]
    /\ victim' = [h \in Txs |-> IF h \in cyc THEN TRUE ELSE victim[h]]
    /\ readSet' = [h \in Txs |-> IF h = t \/ h \in cyc THEN {} ELSE readSet[h]]
    /\ waitRec' = [h \in Txs |-> IF h = t \/ h \in cyc THEN {} ELSE waitRec[h]]
    /\ commitReq' = [commitReq EXCEPT ![t] = "ok"]
    /\ lockBroken' = (lockBroken \/ \E h \in Txs \ ({t} \cup cyc) :
                                       Active(h) /\ readSet[h] \cap w # {})
    /\ wroteBy' = wroteBy \cup {t}
  ELSE
    \* Contended: abort the younger cycle members, record the wait, and wait.
    /\ txState' = [h \in Txs |-> IF h \in cyc THEN "aborted" ELSE txState[h]]
    /\ victim' = [h \in Txs |-> IF h \in cyc THEN TRUE ELSE victim[h]]
    /\ readSet' = [h \in Txs |-> IF h \in cyc THEN {} ELSE readSet[h]]
    /\ waitRec' = [h \in Txs |-> IF h = t THEN w ELSE IF h \in cyc THEN {} ELSE waitRec[h]]
    /\ commitReq' = [commitReq EXCEPT ![t] = "waiting"]
    /\ UNCHANGED <<ver, lockBroken, wroteBy>>

\* The client sends Commit with a non-empty set of writes.
CommitSend(t, w) ==
  /\ Active(t)
  /\ commitReq[t] = "none"
  /\ w # {}
  /\ commitW' = [commitW EXCEPT ![t] = w]
  /\ CommitAttempt(t, w)
  /\ UNCHANGED <<pinned, snap, readVer, oobReq, oobKey, resets>>

\* A waiting Commit is attempted again (a release, or the poll interval).
CommitRetry(t) ==
  /\ commitReq[t] = "waiting"
  /\ CommitAttempt(t, commitW[t])
  /\ UNCHANGED <<commitW, pinned, snap, readVer, oobReq, oobKey, resets>>

\* The wait bound passes: ABORTED ("Too much contention"), the transaction stays active.
CommitTimeout(t) ==
  /\ commitReq[t] = "waiting"
  /\ commitReq' = [commitReq EXCEPT ![t] = "aborted"]
  /\ waitRec' = [waitRec EXCEPT ![t] = {}]
  /\ UNCHANGED <<ver, txState, pinned, snap, readSet, readVer, commitW, victim, oobReq, oobKey,
                 resets, lockBroken, wroteBy>>

\* The client's connection (or gRPC stream) goes away while the Commit waits.
CommitDrop(t) ==
  /\ commitReq[t] = "waiting"
  /\ commitReq' = [commitReq EXCEPT ![t] = "dropped"]
  /\ waitRec' = IF Variant = "no_cancel" THEN waitRec ELSE [waitRec EXCEPT ![t] = {}]
  /\ UNCHANGED <<ver, txState, pinned, snap, readSet, readVer, commitW, victim, oobReq, oobKey,
                 resets, lockBroken, wroteBy>>

\* One attempt of the write outside any transaction.
OobAttempt ==
  LET hs == IF Variant = "optimistic" THEN {} ELSE Holders({oobKey}, 0) IN
  IF hs = {} THEN
    /\ lockBroken' = (lockBroken \/ BreaksLock({oobKey}, 0))
    /\ ver' = Bump({oobKey})
    /\ oobReq' = "ok"
  ELSE
    /\ oobReq' = "waiting"
    /\ UNCHANGED <<ver, lockBroken>>

OobSend ==
  /\ oobReq = "none"
  /\ OobAttempt
  /\ UNCHANGED <<txState, pinned, snap, readSet, readVer, commitReq, commitW, waitRec, victim,
                 oobKey, resets, wroteBy>>

OobRetry ==
  /\ oobReq = "waiting"
  /\ OobAttempt
  /\ UNCHANGED <<txState, pinned, snap, readSet, readVer, commitReq, commitW, waitRec, victim,
                 oobKey, resets, wroteBy>>

OobEnd ==
  /\ oobReq = "waiting"
  /\ oobReq' \in {"aborted", "dropped"}
  /\ UNCHANGED <<ver, txState, pinned, snap, readSet, readVer, commitReq, commitW, waitRec,
                 victim, oobKey, resets, lockBroken, wroteBy>>

\* Reset of the data, or a snapshot restore: every transaction is forgotten (its token is of
\* the previous incarnation), so every lock and wait record goes. Waiting requests stay and are
\* answered by their next attempt.
Reset ==
  /\ resets < MaxResets
  /\ resets' = resets + 1
  /\ ver' = ZeroMap
  /\ txState' = [t \in Txs |-> IF txState[t] = "active" THEN "aborted" ELSE txState[t]]
  /\ readSet' = [t \in Txs |-> {}]
  /\ waitRec' = IF Variant = "no_cancel" THEN waitRec ELSE [t \in Txs |-> {}]
  /\ UNCHANGED <<pinned, snap, readVer, commitReq, commitW, victim, oobReq, oobKey,
                 lockBroken, wroteBy>>

Waiting == {t \in Txs : commitReq[t] = "waiting"}

Quiet ==
  /\ Waiting = {}
  /\ oobReq # "waiting"
  /\ \A t \in Txs : txState[t] # "active"
  /\ UNCHANGED vars

Next ==
  \/ \E t \in Txs : Begin(t) \/ Finish(t) \/ CommitRetry(t) \/ CommitTimeout(t) \/ CommitDrop(t)
  \/ \E t \in Txs, k \in Keys : Read(t, k)
  \/ \E t \in Txs, w \in SUBSET Keys : CommitSend(t, w)
  \/ OobSend \/ OobRetry \/ OobEnd
  \/ Reset
  \/ Quiet

\* The wait bound is a wall-clock timer: a waiting request is eventually answered.
Spec == Init /\ [][Next]_vars
        /\ \A t \in Txs : WF_vars(CommitTimeout(t)) /\ WF_vars(CommitRetry(t))
        /\ WF_vars(OobEnd) /\ WF_vars(OobRetry)

-----------------------------------------------------------------------------

TypeOK ==
  /\ ver \in [Keys -> 0..MaxVer]
  /\ txState \in [Txs -> {"idle", "active", "committed", "aborted"}]
  /\ pinned \in [Txs -> BOOLEAN]
  /\ readSet \in [Txs -> SUBSET Keys]
  /\ commitReq \in [Txs -> ReqStates]
  /\ commitW \in [Txs -> SUBSET Keys]
  /\ waitRec \in [Txs -> SUBSET Keys]
  /\ victim \in [Txs -> BOOLEAN]
  /\ oobReq \in ReqStates
  /\ resets \in 0..MaxResets
  /\ wroteBy \subseteq Txs

\* Locks are released whenever a transaction ends (commit, rollback, expiry, deadlock, reset).
LocksOnlyForActive == \A t \in Txs : ~Active(t) => readSet[t] = {}

\* A document an active transaction read never changes under it.
ReadLocksHonoured == ~lockBroken

\* A transaction that did not commit wrote nothing.
AbortedWritesNothing == \A t \in wroteBy : txState[t] = "committed"

\* A wait record exists only for a Commit that is waiting on behalf of an active transaction.
WaitRecordsBelongToWaiters ==
  \A t \in Txs : waitRec[t] # {} => (commitReq[t] = "waiting" /\ Active(t))

\* No two Commits wait on each other's locks: the cycle is broken when it would form.
NoWaitCycle ==
  \A a, b \in Txs :
    (a # b /\ commitReq[a] = "waiting" /\ commitReq[b] = "waiting" /\ Active(a) /\ Active(b))
      => ~(waitRec[a] \cap readSet[b] # {} /\ waitRec[b] \cap readSet[a] # {})

\* Every waiting request is answered (or its client goes away).
CommitsAnswered == \A t \in Txs : commitReq[t] = "waiting" ~> commitReq[t] \in {"ok", "aborted", "dropped"}
OobAnswered == oobReq = "waiting" ~> oobReq \in {"ok", "aborted", "dropped"}

=============================================================================
