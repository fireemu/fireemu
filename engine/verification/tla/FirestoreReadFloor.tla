------------------------- MODULE FirestoreReadFloor -------------------------
EXTENDS Naturals

CONSTANTS LegacyReadFloor, BrokenTxIsolation

\* Operation kinds covering every former `observe_firestore_read_ns` site:
\* - ordinary reads (REST/gRPC get, batchGet, list, runQuery, aggregations, explain, gRPC listen)
\* - read-only and read-write transactions (isolated via forked snapshot view)
\* - non-mutating commits (empty, verify-only, identical update, unread tx empty commit, read tx empty commit)
ReadOps == {"get", "batchGet", "list", "runQuery", "aggCount", "aggSum", "aggAvg", "aggMixed", "explainPlan", "explainAnalyze", "listen"}
TxOps == {"roTx", "rwTx"}
NoopCommitOps == {"noopEmpty", "noopVerify", "noopSameUpdate", "txEmptyUnread", "txEmptyAfterRead"}
Ops == ReadOps \cup TxOps \cup NoopCommitOps

\* Times: past (0), frozen instant (1), and monotonic microsecond bumps (2..4).
Frozen == 1
Max(a, b) == IF a >= b THEN a ELSE b

VARIABLES op, initialCommit, lastCommit, readFloor, storeVer, txPinned, txSnapVer, txReadTime,
          commit1, commit2, replaySees1, txSeesWrite1, step
vars == <<op, initialCommit, lastCommit, readFloor, storeVer, txPinned, txSnapVer, txReadTime,
          commit1, commit2, replaySees1, txSeesWrite1, step>>

Init ==
  /\ op \in Ops
  /\ initialCommit \in 0..1
  /\ lastCommit = initialCommit
  /\ readFloor = 0
  /\ storeVer = 1
  /\ txPinned = FALSE
  /\ txSnapVer = 0
  /\ txReadTime = 0
  /\ commit1 = 0
  /\ commit2 = 0
  /\ replaySees1 = FALSE
  /\ txSeesWrite1 = FALSE
  /\ step = 0

EffectiveNow == Max(lastCommit, Frozen)

NextCommitTime(floorCommit, floorRead) ==
  LET floor == Max(floorCommit, floorRead)
  IN IF Frozen <= floor THEN floor + 1 ELSE Frozen

\* Step 0 -> 1: perform the read, transaction begin+read, or non-mutating commit at Frozen.
PerformOp ==
  /\ step = 0
  /\ IF op \in ReadOps THEN
       /\ readFloor' = IF LegacyReadFloor THEN Max(readFloor, EffectiveNow) ELSE readFloor
       /\ lastCommit' = lastCommit
       /\ txPinned' = FALSE
       /\ txSnapVer' = 0
       /\ txReadTime' = 0
     ELSE IF op \in TxOps THEN
       \* Transaction pins its forked B-tree snapshot (`storeVer`) without advancing the commit floor.
       /\ readFloor' = IF LegacyReadFloor THEN Max(readFloor, EffectiveNow) ELSE readFloor
       /\ lastCommit' = lastCommit
       /\ txPinned' = TRUE
       /\ txSnapVer' = storeVer
       /\ txReadTime' = EffectiveNow
     ELSE IF op = "txEmptyAfterRead" THEN
       \* Empty commit of a transaction that has already read answers its first read time and
       \* consumes no commit time (`store.rs:4782-4789, 4920-4925`).
       /\ readFloor' = IF LegacyReadFloor THEN Max(readFloor, EffectiveNow) ELSE readFloor
       /\ lastCommit' = lastCommit
       /\ txPinned' = FALSE
       /\ txSnapVer' = 0
       /\ txReadTime' = 0
     ELSE
       \* Other non-mutating commits (empty, verify, identical update, unread tx empty commit)
       \* consume a monotonic commit time even though no document changes.
       /\ readFloor' = readFloor
       /\ lastCommit' = NextCommitTime(lastCommit, readFloor)
       /\ txPinned' = FALSE
       /\ txSnapVer' = 0
       /\ txReadTime' = 0
  /\ step' = 1
  /\ UNCHANGED <<op, initialCommit, storeVer, commit1, commit2, replaySees1, txSeesWrite1>>

\* Step 1 -> 2: first outside mutating write at the same frozen instant.
FirstWrite ==
  /\ step = 1
  /\ commit1' = NextCommitTime(lastCommit, readFloor)
  /\ lastCommit' = commit1'
  /\ storeVer' = storeVer + 1
  /\ step' = 2
  /\ UNCHANGED <<op, initialCommit, readFloor, txPinned, txSnapVer, txReadTime, commit2, replaySees1, txSeesWrite1>>

\* Step 2 -> 3: second consecutive mutating write at the same frozen instant (+1us).
SecondWrite ==
  /\ step = 2
  /\ commit2' = NextCommitTime(lastCommit, readFloor)
  /\ lastCommit' = commit2'
  /\ storeVer' = storeVer + 1
  /\ step' = 3
  /\ UNCHANGED <<op, initialCommit, readFloor, txPinned, txSnapVer, txReadTime, commit1, replaySees1, txSeesWrite1>>

\* Step 3 -> 4: explicit replay at readTime = Frozen, and re-read inside any open transaction.
ReplayAndTxCheck ==
  /\ step = 3
  /\ replaySees1' = (commit1 <= Frozen)
  /\ txSeesWrite1' =
       IF txPinned THEN
         IF BrokenTxIsolation THEN (commit1 <= txReadTime \/ storeVer > txSnapVer)
         ELSE (txSnapVer > 1)
       ELSE FALSE
  /\ step' = 4
  /\ UNCHANGED <<op, initialCommit, lastCommit, readFloor, storeVer, txPinned, txSnapVer, txReadTime, commit1, commit2>>

Done == step = 4 /\ UNCHANGED vars

Next == PerformOp \/ FirstWrite \/ SecondWrite \/ ReplayAndTxCheck \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(PerformOp) /\ WF_vars(FirstWrite) /\ WF_vars(SecondWrite) /\ WF_vars(ReplayAndTxCheck)

NoFloorOps == ReadOps \cup TxOps \cup {"txEmptyAfterRead"}
CommitFloorNoopOps == {"noopEmpty", "noopVerify", "noopSameUpdate", "txEmptyUnread"}

\* Invariant 1: No read, transaction, or read-then-empty-commit raises the commit floor.
ReadsDoNotAdvanceFloor ==
  /\ (op \in NoFloorOps => readFloor = 0)
  /\ (op \in NoFloorOps /\ step = 1 => lastCommit = initialCommit)
  /\ (op \in NoFloorOps /\ step >= 2 /\ initialCommit < Frozen => commit1 = Frozen)
  /\ (op \in NoFloorOps /\ step = 4 => replaySees1 = (initialCommit < Frozen))

\* Invariant 2: Active transactions stay isolated from outside writes, even at the same frozen timestamp.
TxIsolation ==
  (op \in TxOps /\ step = 4) => ~txSeesWrite1

\* Invariant 3: Commit times are strictly monotonic; consecutive frozen writes always advance by +1us.
CommitTimesStrictlyMonotonic ==
  /\ (step >= 2 => commit1 > initialCommit)
  /\ (step >= 3 => commit2 = commit1 + 1 /\ commit2 > commit1)

\* Invariant 4: Non-mutating commits other than read-then-empty-commit consume a commit time.
NoopCommitAdvancesFloor ==
  /\ (op \in CommitFloorNoopOps /\ step >= 2 => commit1 = Max(initialCommit + 1, Frozen) + 1)
  /\ (op \in CommitFloorNoopOps /\ step = 4 => ~replaySees1)

Completes == <>(step = 4)
=============================================================================
