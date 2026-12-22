-------------------------- MODULE FirestoreTxLocks --------------------------
EXTENDS Naturals, FiniteSets, Sequences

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
     no wait record behind;
   - a transaction begun as the retry of a live one (its commit was refused and
     the client gave it up) rolls that one back first, so its locks hold up
     neither the new attempt nor anyone else (store.rs retry_transaction);
   - on the gRPC Write stream (streams.rs write_stream, handle_write_request)
     the requests of one stream are handled one at a time, in order: a write
     that runs into the locks is held on its stream, the requests the client
     sends behind it queue unprocessed, and the held write is attempted again
     until it goes through or its bound passes, when the stream ends ABORTED
     and the queued requests are discarded; a half-close does not end the wait
     (the queue is drained, then the stream ends OK); a stream reset or a
     dropped connection discards the held write and its held record.

   A transaction pins its read snapshot at its first read (femu_services.c
   tx_touch_for_read), so the commit still validates what it read against the
   store (the optimistic check the C implementation already had).

   `Variant` selects the behavior checked:
     "fixed"        the implementation;
     "optimistic"   the behavior before this change: writes ignore the locks;
     "no_cancel"    a dropped waiting request keeps its wait record;
     "no_deadlock"  commits never look for a lock cycle;
     "ws_no_hold"   a contended Write-stream write is answered ABORTED at once;
     "ws_overtake"  a request queued behind a held Write-stream write is handled
                    before it;
     "ws_no_cancel" a Write stream that is reset keeps its held record;
     "retry_keeps"  a retry leaves the live attempt it names with its locks.
   Only "fixed" satisfies every invariant (see FirestoreTxLocks*.cfg).
   `MaxWsReqs` bounds the requests of the Write stream: FirestoreTxLocks.cfg
   leaves the stream idle (0) for the two-transaction checks, and
   FirestoreTxLocksWs.cfg and the ws_* variants run it against one holder. *)

CONSTANTS Keys, Txs, MaxVer, MaxResets, MaxWsReqs, Variant

ASSUME Txs \subseteq Nat
ASSUME MaxWsReqs \in Nat
ASSUME Variant \in {"fixed", "optimistic", "no_cancel", "no_deadlock",
                    "ws_no_hold", "ws_overtake", "ws_no_cancel", "retry_keeps"}

WsLive == {"open", "halfclosed"}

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
  \* One gRPC Write stream (writes outside any transaction)
  wsConn,       \* "open", "halfclosed" (client done sending), "ok", "aborted", "reset"
  wsQ,          \* Seq(<<index, key>>): requests received and not yet answered, in order
  wsSent,       \* 0..MaxWsReqs: requests the client has sent
  wsHeld,       \* BOOLEAN: the head request is held (the server's held record)
  wsApplied,    \* Seq(index): the stream's requests whose writes were applied, in order
  wsEarly,      \* a contended stream write was refused before its wait passed
  \* History variables for the safety properties
  retried,      \* SUBSET Txs: transactions a retry named
  lockBroken,   \* a document read by an active transaction changed under it
  wroteBy       \* SUBSET Txs: transactions whose writes were applied

wsVars == <<wsConn, wsQ, wsSent, wsHeld, wsApplied, wsEarly>>

vars == <<ver, txState, pinned, snap, readSet, readVer, commitReq, commitW, waitRec,
          victim, oobReq, oobKey, resets, retried, lockBroken, wroteBy, wsVars>>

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
  /\ retried = {}
  /\ lockBroken = FALSE
  /\ wroteBy = {}
  /\ wsConn = "open"
  /\ wsQ = <<>>
  /\ wsSent = 0
  /\ wsHeld = FALSE
  /\ wsApplied = <<>>
  /\ wsEarly = FALSE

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
  /\ UNCHANGED <<retried, wsVars>>

\* `beginTransaction` with `retryTransaction` = p: the retry t begins, and p ends if it is still live. A Commit of p that
\* waits is answered by its next attempt.
Retry(t, p) ==
  /\ txState[t] = "idle"
  /\ txState[p] # "idle"
  /\ txState' = [txState EXCEPT ![t] = "active",
                                ![p] = IF @ = "active" /\ Variant # "retry_keeps" THEN "aborted" ELSE @]
  /\ readSet' = IF Variant = "retry_keeps" THEN readSet ELSE [readSet EXCEPT ![p] = {}]
  /\ waitRec' = IF Variant = "retry_keeps" THEN waitRec ELSE [waitRec EXCEPT ![p] = {}]
  /\ retried' = retried \cup {p}
  /\ UNCHANGED <<ver, pinned, snap, readVer, commitReq, commitW, victim, oobReq, oobKey, resets,
                 lockBroken, wroteBy>>
  /\ UNCHANGED wsVars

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
  /\ UNCHANGED <<retried, wsVars>>

\* A transaction ends without writing: rollback, or its idle or lifetime budget runs out.
Finish(t) ==
  /\ Active(t)
  /\ txState' = [txState EXCEPT ![t] = "aborted"]
  /\ readSet' = [readSet EXCEPT ![t] = {}]
  /\ waitRec' = [waitRec EXCEPT ![t] = {}]
  /\ UNCHANGED <<ver, pinned, snap, readVer, commitReq, commitW, victim, oobReq, oobKey,
                 resets, lockBroken, wroteBy>>
  /\ UNCHANGED <<retried, wsVars>>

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
  /\ UNCHANGED <<retried, wsVars>>

\* A waiting Commit is attempted again (a release, or the poll interval).
CommitRetry(t) ==
  /\ commitReq[t] = "waiting"
  /\ CommitAttempt(t, commitW[t])
  /\ UNCHANGED <<commitW, pinned, snap, readVer, oobReq, oobKey, resets>>
  /\ UNCHANGED <<retried, wsVars>>

\* The wait bound passes: ABORTED ("Too much contention"), the transaction stays active.
CommitTimeout(t) ==
  /\ commitReq[t] = "waiting"
  /\ commitReq' = [commitReq EXCEPT ![t] = "aborted"]
  /\ waitRec' = [waitRec EXCEPT ![t] = {}]
  /\ UNCHANGED <<ver, txState, pinned, snap, readSet, readVer, commitW, victim, oobReq, oobKey,
                 resets, lockBroken, wroteBy>>
  /\ UNCHANGED <<retried, wsVars>>

\* The client's connection (or gRPC stream) goes away while the Commit waits.
CommitDrop(t) ==
  /\ commitReq[t] = "waiting"
  /\ commitReq' = [commitReq EXCEPT ![t] = "dropped"]
  /\ waitRec' = IF Variant = "no_cancel" THEN waitRec ELSE [waitRec EXCEPT ![t] = {}]
  /\ UNCHANGED <<ver, txState, pinned, snap, readSet, readVer, commitW, victim, oobReq, oobKey,
                 resets, lockBroken, wroteBy>>
  /\ UNCHANGED <<retried, wsVars>>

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
  /\ UNCHANGED <<retried, wsVars>>

OobRetry ==
  /\ oobReq = "waiting"
  /\ OobAttempt
  /\ UNCHANGED <<txState, pinned, snap, readSet, readVer, commitReq, commitW, waitRec, victim,
                 oobKey, resets, wroteBy>>
  /\ UNCHANGED <<retried, wsVars>>

OobEnd ==
  /\ oobReq = "waiting"
  /\ oobReq' \in {"aborted", "dropped"}
  /\ UNCHANGED <<ver, txState, pinned, snap, readSet, readVer, commitReq, commitW, waitRec,
                 victim, oobKey, resets, lockBroken, wroteBy>>
  /\ UNCHANGED <<retried, wsVars>>

\* Reset of the data, or a snapshot restore: every transaction is forgotten (its token is of
\* the previous incarnation), so every lock and wait record goes. Waiting requests stay and are
\* answered by their next attempt. A live Write stream ends ABORTED ("the session was reset"),
\* its held write and queued requests with it.
Reset ==
  /\ resets < MaxResets
  /\ resets' = resets + 1
  /\ ver' = ZeroMap
  /\ txState' = [t \in Txs |-> IF txState[t] = "active" THEN "aborted" ELSE txState[t]]
  /\ readSet' = [t \in Txs |-> {}]
  /\ waitRec' = IF Variant = "no_cancel" THEN waitRec ELSE [t \in Txs |-> {}]
  /\ IF wsConn \in WsLive
       THEN /\ wsConn' = "aborted"
            /\ wsQ' = <<>>
            /\ wsHeld' = FALSE
       ELSE UNCHANGED <<wsConn, wsQ, wsHeld>>
  /\ UNCHANGED <<pinned, snap, readVer, commitReq, commitW, victim, oobReq, oobKey,
                 retried, lockBroken, wroteBy, wsSent, wsApplied, wsEarly>>

\* --- The gRPC Write stream ---

TxVars == <<txState, pinned, snap, readSet, readVer, commitReq, commitW, waitRec, victim,
            oobReq, oobKey, resets, retried, wroteBy>>

\* The client sends one more WriteRequest that writes `k`; it queues behind any request not yet
\* answered.
WsSend(k) ==
  /\ wsConn = "open"
  /\ wsSent < MaxWsReqs
  /\ wsSent' = wsSent + 1
  /\ wsQ' = Append(wsQ, <<wsSent + 1, k>>)
  /\ UNCHANGED <<ver, lockBroken, wsConn, wsHeld, wsApplied, wsEarly>>
  /\ UNCHANGED TxVars

\* Applies request `r` of the stream (no holder covers it); `rest` is the queue left after it.
WsApply(r, rest) ==
  /\ lockBroken' = (lockBroken \/ BreaksLock({r[2]}, 0))
  /\ ver' = Bump({r[2]})
  /\ wsApplied' = Append(wsApplied, r[1])
  /\ wsQ' = rest

\* One attempt of the request at the head of the stream: on arrival, and on every retry while it
\* is held.
WsAttempt ==
  /\ wsConn \in WsLive
  /\ wsQ # <<>>
  /\ LET r == Head(wsQ)
         hs == IF Variant = "optimistic" THEN {} ELSE Holders({r[2]}, 0)
     IN IF hs = {} THEN
          /\ WsApply(r, Tail(wsQ))
          /\ wsHeld' = FALSE
          /\ UNCHANGED <<wsConn, wsEarly>>
        ELSE IF Variant = "ws_no_hold" THEN
          \* The behavior before this change: ABORTED at once, the stream ends.
          /\ wsConn' = "aborted"
          /\ wsQ' = <<>>
          /\ wsHeld' = FALSE
          /\ wsEarly' = TRUE
          /\ UNCHANGED <<ver, lockBroken, wsApplied>>
        ELSE
          /\ wsHeld' = TRUE
          /\ UNCHANGED <<ver, lockBroken, wsConn, wsQ, wsApplied, wsEarly>>
  /\ UNCHANGED wsSent
  /\ UNCHANGED TxVars

\* The broken variant: a request queued behind the held head is handled first.
WsOvertake ==
  /\ Variant = "ws_overtake"
  /\ wsConn \in WsLive
  /\ wsHeld
  /\ Len(wsQ) >= 2
  /\ Holders({wsQ[2][2]}, 0) = {}
  /\ WsApply(wsQ[2], <<Head(wsQ)>> \o SubSeq(wsQ, 3, Len(wsQ)))
  /\ UNCHANGED <<wsConn, wsSent, wsHeld, wsEarly>>
  /\ UNCHANGED TxVars

\* The held write's bound passes: the stream ends ABORTED ("Too much contention"); the requests
\* queued behind it are never handled.
WsTimeout ==
  /\ wsConn \in WsLive
  /\ wsHeld
  /\ wsConn' = "aborted"
  /\ wsQ' = <<>>
  /\ wsHeld' = FALSE
  /\ UNCHANGED <<ver, lockBroken, wsSent, wsApplied, wsEarly>>
  /\ UNCHANGED TxVars

\* The client half-closes: what it sent is still handled.
WsHalfClose ==
  /\ wsConn = "open"
  /\ wsConn' = "halfclosed"
  /\ UNCHANGED <<ver, lockBroken, wsQ, wsSent, wsHeld, wsApplied, wsEarly>>
  /\ UNCHANGED TxVars

\* Every request of a half-closed stream is answered: the stream ends OK.
WsFinish ==
  /\ wsConn = "halfclosed"
  /\ wsQ = <<>>
  /\ wsConn' = "ok"
  /\ UNCHANGED <<ver, lockBroken, wsQ, wsSent, wsHeld, wsApplied, wsEarly>>
  /\ UNCHANGED TxVars

\* The client resets the stream, or its connection closes: the held write and the queued requests
\* are discarded with the stream.
WsDrop ==
  /\ wsConn \in WsLive
  /\ wsConn' = "reset"
  /\ wsQ' = <<>>
  /\ wsHeld' = IF Variant = "ws_no_cancel" THEN wsHeld ELSE FALSE
  /\ UNCHANGED <<ver, lockBroken, wsSent, wsApplied, wsEarly>>
  /\ UNCHANGED TxVars

Waiting == {t \in Txs : commitReq[t] = "waiting"}

Quiet ==
  /\ Waiting = {}
  /\ oobReq # "waiting"
  /\ wsConn \notin WsLive
  /\ \A t \in Txs : txState[t] # "active"
  /\ UNCHANGED vars

Next ==
  \/ \E t \in Txs : Begin(t) \/ Finish(t) \/ CommitRetry(t) \/ CommitTimeout(t) \/ CommitDrop(t)
  \/ \E t \in Txs, k \in Keys : Read(t, k)
  \/ \E t \in Txs, w \in SUBSET Keys : CommitSend(t, w)
  \/ OobSend \/ OobRetry \/ OobEnd
  \/ Reset
  \/ \E k \in Keys : WsSend(k)
  \/ WsAttempt \/ WsOvertake \/ WsTimeout \/ WsHalfClose \/ WsFinish \/ WsDrop
  \/ \E t, p \in Txs : Retry(t, p)
  \/ Quiet

\* The wait bound is a wall-clock timer: a waiting request is eventually answered.
Spec == Init /\ [][Next]_vars
        /\ \A t \in Txs : WF_vars(CommitTimeout(t)) /\ WF_vars(CommitRetry(t))
        /\ WF_vars(OobEnd) /\ WF_vars(OobRetry)
        /\ WF_vars(WsAttempt) /\ WF_vars(WsTimeout) /\ WF_vars(WsFinish)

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
  /\ retried \subseteq Txs
  /\ wsConn \in WsLive \cup {"ok", "aborted", "reset"}
  /\ wsSent \in 0..MaxWsReqs
  /\ wsHeld \in BOOLEAN
  /\ wsEarly \in BOOLEAN

\* Locks are released whenever a transaction ends (commit, rollback, expiry, deadlock, reset).
LocksOnlyForActive == \A t \in Txs : ~Active(t) => readSet[t] = {}

\* The attempt a retry named holds nothing up.
RetriedHoldsNothing == \A t \in retried : readSet[t] = {} /\ waitRec[t] = {}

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

\* The stream's writes are applied in the order the client sent them, none skipped.
WsInOrder == \A i \in 1..Len(wsApplied) : wsApplied[i] = i

\* A held record exists only for the head request of a live stream.
WsHeldOnlyLive == wsHeld => (wsConn \in WsLive /\ wsQ # <<>>)

\* A contended stream write waits: it is refused only once its bound passes.
WsContentionWaits == ~wsEarly

\* A held stream write is eventually answered, or its stream goes away.
WsAnswered == wsHeld ~> ~wsHeld

=============================================================================
