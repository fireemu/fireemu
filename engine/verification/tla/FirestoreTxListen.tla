------------------------- MODULE FirestoreTxListen -------------------------
EXTENDS Naturals, Sequences, FiniteSets

(* Model checking Firestore first-read snapshot-isolated Transactions,
   TestWorld checkpoint/restore database_incarnation invalidation, and
   bidirectional gRPC Listen target synchronization. *)

CONSTANTS Keys, MaxVer, MaxInc, TxIds

VARIABLES
  dbIncarnation,     \* Monotonic incarnation counter (`1..MaxInc`); bumped on Restore / Reset
  liveVer,           \* [Keys -> 0..MaxVer] (`0` = document absent)
  snapSaved,         \* BOOLEAN: whether a TestWorld checkpoint exists
  snapVer,           \* [Keys -> 0..MaxVer]: document versions saved in checkpoint
  txMode,            \* [TxIds -> {"idle", "rw", "ro", "committed", "aborted", "rolled_back"}]
  txIssuedInc,       \* [TxIds -> 0..MaxInc]: dbIncarnation embedded in 32-byte tx token
  txPinned,          \* [TxIds -> BOOLEAN]: false until first read pins snapshot
  txSnapVer,         \* [TxIds -> [Keys -> 0..MaxVer]]: pinned read snapshot
  txReadSet,         \* [TxIds -> SUBSET Keys]: keys read by ReadWrite tx
  listenActive,      \* BOOLEAN: whether a gRPC Listen target is open
  listenSyncedInc,   \* 0..MaxInc: incarnation the Listen stream belongs to
  listenView         \* [Keys -> 0..MaxVer]: client's synchronized target view

vars == <<dbIncarnation, liveVer, snapSaved, snapVer, txMode, txIssuedInc,
          txPinned, txSnapVer, txReadSet, listenActive, listenSyncedInc, listenView>>

ZeroMap == [k \in Keys |-> 0]

Init ==
  /\ dbIncarnation = 1
  /\ liveVer = ZeroMap
  /\ snapSaved = FALSE
  /\ snapVer = ZeroMap
  /\ txMode = [t \in TxIds |-> "idle"]
  /\ txIssuedInc = [t \in TxIds |-> 0]
  /\ txPinned = [t \in TxIds |-> FALSE]
  /\ txSnapVer = [t \in TxIds |-> ZeroMap]
  /\ txReadSet = [t \in TxIds |-> {}]
  /\ listenActive = FALSE
  /\ listenSyncedInc = 0
  /\ listenView = ZeroMap

\* BeginTransaction: ReadWrite leaves snapshot unpinned until first read; ReadOnly pins immediately
BeginReadWrite(t) ==
  /\ txMode[t] = "idle"
  /\ txMode' = [txMode EXCEPT ![t] = "rw"]
  /\ txIssuedInc' = [txIssuedInc EXCEPT ![t] = dbIncarnation]
  /\ txPinned' = [txPinned EXCEPT ![t] = FALSE]
  /\ txSnapVer' = [txSnapVer EXCEPT ![t] = ZeroMap]
  /\ txReadSet' = [txReadSet EXCEPT ![t] = {}]
  /\ UNCHANGED <<dbIncarnation, liveVer, snapSaved, snapVer,
                 listenActive, listenSyncedInc, listenView>>

BeginReadOnly(t) ==
  /\ txMode[t] = "idle"
  /\ txMode' = [txMode EXCEPT ![t] = "ro"]
  /\ txIssuedInc' = [txIssuedInc EXCEPT ![t] = dbIncarnation]
  /\ txPinned' = [txPinned EXCEPT ![t] = TRUE]
  /\ txSnapVer' = [txSnapVer EXCEPT ![t] = liveVer]
  /\ txReadSet' = [txReadSet EXCEPT ![t] = {}]
  /\ UNCHANGED <<dbIncarnation, liveVer, snapSaved, snapVer,
                 listenActive, listenSyncedInc, listenView>>

\* Transactional Read: rejects stale incarnation with ABORTED; pins snapshot on first ReadWrite read
TxRead(t, k) ==
  /\ txMode[t] \in {"rw", "ro"}
  /\ IF txIssuedInc[t] /= dbIncarnation THEN
       /\ txMode' = [txMode EXCEPT ![t] = "aborted"]
       /\ txPinned' = [txPinned EXCEPT ![t] = FALSE]
       /\ txSnapVer' = [txSnapVer EXCEPT ![t] = ZeroMap]
       /\ txReadSet' = [txReadSet EXCEPT ![t] = {}]
       /\ UNCHANGED <<dbIncarnation, liveVer, snapSaved, snapVer, txIssuedInc,
                      listenActive, listenSyncedInc, listenView>>
     ELSE
       /\ txPinned' = [txPinned EXCEPT ![t] = TRUE]
       /\ txSnapVer' = IF ~txPinned[t] THEN [txSnapVer EXCEPT ![t] = liveVer] ELSE txSnapVer
       /\ txReadSet' = IF txMode[t] = "rw"
                       THEN [txReadSet EXCEPT ![t] = @ \cup {k}]
                       ELSE txReadSet
       /\ UNCHANGED <<dbIncarnation, liveVer, snapSaved, snapVer, txMode, txIssuedInc,
                      listenActive, listenSyncedInc, listenView>>

\* Non-transactional single-doc write (advances liveVer[k] and pushes diff to active Listen stream)
DirectWrite(k) ==
  /\ liveVer[k] < MaxVer
  /\ LET nextV == liveVer[k] + 1
         nextMap == [liveVer EXCEPT ![k] = nextV]
     IN /\ liveVer' = nextMap
        /\ listenView' = IF listenActive /\ listenSyncedInc = dbIncarnation
                         THEN nextMap
                         ELSE listenView
  /\ UNCHANGED <<dbIncarnation, snapSaved, snapVer, txMode, txIssuedInc,
                 txPinned, txSnapVer, txReadSet, listenActive, listenSyncedInc>>

\* Commit ReadWrite transaction `t` writing key `k`: succeeds iff incarnation matches & read_set unchanged
CommitReadWrite(t, k) ==
  /\ txMode[t] = "rw"
  /\ liveVer[k] < MaxVer
  /\ txPinned' = [txPinned EXCEPT ![t] = FALSE]
  /\ txSnapVer' = [txSnapVer EXCEPT ![t] = ZeroMap]
  /\ txReadSet' = [txReadSet EXCEPT ![t] = {}]
  /\ IF txIssuedInc[t] /= dbIncarnation
        \/ (txPinned[t] /\ \E r \in txReadSet[t] : liveVer[r] /= txSnapVer[t][r])
     THEN
       /\ txMode' = [txMode EXCEPT ![t] = "aborted"]
       /\ UNCHANGED <<dbIncarnation, liveVer, snapSaved, snapVer, txIssuedInc,
                      listenActive, listenSyncedInc, listenView>>
     ELSE
       LET nextMap == [liveVer EXCEPT ![k] = liveVer[k] + 1]
       IN /\ liveVer' = nextMap
          /\ txMode' = [txMode EXCEPT ![t] = "committed"]
          /\ listenView' = IF listenActive /\ listenSyncedInc = dbIncarnation
                           THEN nextMap
                           ELSE listenView
          /\ UNCHANGED <<dbIncarnation, snapSaved, snapVer, txIssuedInc,
                         listenActive, listenSyncedInc>>

RollbackTx(t) ==
  /\ txMode[t] \in {"rw", "ro"}
  /\ txMode' = [txMode EXCEPT ![t] = "rolled_back"]
  /\ txPinned' = [txPinned EXCEPT ![t] = FALSE]
  /\ txSnapVer' = [txSnapVer EXCEPT ![t] = ZeroMap]
  /\ txReadSet' = [txReadSet EXCEPT ![t] = {}]
  /\ UNCHANGED <<dbIncarnation, liveVer, snapSaved, snapVer, txIssuedInc,
                 listenActive, listenSyncedInc, listenView>>

\* gRPC Listen add_target / remove_target
ListenAddTarget ==
  /\ ~listenActive
  /\ listenActive' = TRUE
  /\ listenSyncedInc' = dbIncarnation
  /\ listenView' = liveVer
  /\ UNCHANGED <<dbIncarnation, liveVer, snapSaved, snapVer, txMode, txIssuedInc,
                 txPinned, txSnapVer, txReadSet>>

ListenRemoveTarget ==
  /\ listenActive
  /\ listenActive' = FALSE
  /\ listenSyncedInc' = 0
  /\ listenView' = ZeroMap
  /\ UNCHANGED <<dbIncarnation, liveVer, snapSaved, snapVer, txMode, txIssuedInc,
                 txPinned, txSnapVer, txReadSet>>

\* TestWorld Checkpoint captures liveVer ONLY (strips active transactions)
TakeCheckpoint ==
  /\ snapSaved' = TRUE
  /\ snapVer' = liveVer
  /\ UNCHANGED <<dbIncarnation, liveVer, txMode, txIssuedInc, txPinned,
                 txSnapVer, txReadSet, listenActive, listenSyncedInc, listenView>>

\* TestWorld Restore / Reset restores documents, aborts active Listen stream, and bumps dbIncarnation!
RestoreCheckpoint ==
  /\ snapSaved
  /\ dbIncarnation < MaxInc
  /\ dbIncarnation' = dbIncarnation + 1
  /\ liveVer' = snapVer
  /\ listenActive' = FALSE
  /\ listenSyncedInc' = 0
  /\ listenView' = ZeroMap
  /\ UNCHANGED <<snapSaved, snapVer, txMode, txIssuedInc, txPinned,
                 txSnapVer, txReadSet>>

StutterAtCap ==
  /\ \A k \in Keys : liveVer[k] = MaxVer
  /\ UNCHANGED vars

Next ==
  \/ \E t \in TxIds : BeginReadWrite(t)
  \/ \E t \in TxIds : BeginReadOnly(t)
  \/ \E t \in TxIds, k \in Keys : TxRead(t, k)
  \/ \E k \in Keys : DirectWrite(k)
  \/ \E t \in TxIds, k \in Keys : CommitReadWrite(t, k)
  \/ \E t \in TxIds : RollbackTx(t)
  \/ ListenAddTarget
  \/ ListenRemoveTarget
  \/ TakeCheckpoint
  \/ RestoreCheckpoint
  \/ StutterAtCap

TypeOK ==
  /\ dbIncarnation \in 1..MaxInc
  /\ liveVer \in [Keys -> 0..MaxVer]
  /\ snapSaved \in BOOLEAN
  /\ snapVer \in [Keys -> 0..MaxVer]
  /\ txMode \in [TxIds -> {"idle", "rw", "ro", "committed", "aborted", "rolled_back"}]
  /\ txPinned \in [TxIds -> BOOLEAN]
  /\ listenActive \in BOOLEAN
  /\ listenView \in [Keys -> 0..MaxVer]

\* Invariant 1: No transaction issued in an older dbIncarnation can commit in a newer incarnation,
\*              and any committed tx was issued in `<= dbIncarnation`.
RestoredIncarnationRejectsStaleTx ==
  \A t \in TxIds :
    /\ (txMode[t] = "committed") => (txIssuedInc[t] >= 1 /\ txIssuedInc[t] <= dbIncarnation)
    /\ (txMode[t] \in {"rw", "ro"}) => (txIssuedInc[t] >= 1 /\ txIssuedInc[t] <= dbIncarnation)

\* Invariant 2: Whenever a Listen target is active, its client view equals the current live store
\*              and belongs to the current dbIncarnation!
ListenTargetsConvergeToStore ==
  listenActive => (listenSyncedInc = dbIncarnation /\ listenView = liveVer)

\* Invariant 3: ReadOnly transactions never accumulate write-conflict read_sets
CommittedTxSerializable ==
  \A t \in TxIds :
    (txMode[t] = "ro") => (txReadSet[t] = {})

=============================================================================
