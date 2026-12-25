---- MODULE CowSnapshotStore ----
EXTENDS Naturals, FiniteSets

CONSTANTS
  Keys,       \* e.g. {"k1", "k2"}
  Vals,       \* e.g. {"v1", "v2"}
  SnapSlots,  \* e.g. {"s1", "s2"}
  MaxNodes,   \* e.g. 5 (>= Cardinality(SnapSlots) + 3 so a free CoW root always exists)
  MaxVersion, \* e.g. 2
  MaxEpoch    \* e.g. 2

NoneVal == "NONE"
NodeIds == 1..MaxNodes
EmptyMap == [k \in Keys |-> NoneVal]

VARIABLES
  nodeAlive,       \* [NodeIds -> BOOLEAN]
  nodeRc,          \* [NodeIds -> Nat]
  nodeMap,         \* [NodeIds -> [Keys -> Vals \cup {NoneVal}]]
  liveRoot,        \* NodeIds
  baselineRoot,    \* NodeIds
  baselineGhost,   \* Ghost copy of map at baseline capture time
  baselineVer,     \* Captured commit_version at baseline capture time
  snapValid,       \* [SnapSlots -> BOOLEAN]
  snapRoot,        \* [SnapSlots -> 0..MaxNodes]
  snapGhost,       \* [SnapSlots -> [Keys -> Vals \cup {NoneVal}]]
  snapVer,         \* [SnapSlots -> 0..MaxVersion]
  version,         \* 0..MaxVersion
  epoch            \* 0..MaxEpoch

vars == <<nodeAlive, nodeRc, nodeMap, liveRoot, baselineRoot, baselineGhost, baselineVer,
          snapValid, snapRoot, snapGhost, snapVer, version, epoch>>

ExpectedRc(n) ==
  (IF liveRoot = n THEN 1 ELSE 0) +
  (IF baselineRoot = n THEN 1 ELSE 0) +
  Cardinality({s \in SnapSlots : snapValid[s] /\ snapRoot[s] = n})

TypeOK ==
  /\ nodeAlive \in [NodeIds -> BOOLEAN]
  /\ nodeRc \in [NodeIds -> 0..(Cardinality(SnapSlots) + 2)]
  /\ nodeMap \in [NodeIds -> [Keys -> (Vals \cup {NoneVal})]]
  /\ liveRoot \in NodeIds
  /\ baselineRoot \in NodeIds
  /\ baselineGhost \in [Keys -> (Vals \cup {NoneVal})]
  /\ baselineVer \in 0..MaxVersion
  /\ snapValid \in [SnapSlots -> BOOLEAN]
  /\ snapRoot \in [SnapSlots -> (0..MaxNodes)]
  /\ snapGhost \in [SnapSlots -> [Keys -> (Vals \cup {NoneVal})]]
  /\ snapVer \in [SnapSlots -> (0..MaxVersion)]
  /\ version \in 0..MaxVersion
  /\ epoch \in 0..MaxEpoch

\* Safety 1: Reference counts match live + baseline + active snapshot references (no leaks, no UAF)
RefcountsExact ==
  \A n \in NodeIds :
    /\ nodeRc[n] = ExpectedRc(n)
    /\ (nodeAlive[n] <=> (ExpectedRc(n) > 0))

\* Safety 2: Every captured snapshot and the baseline remain strictly immutable across CoW mutations
SnapshotsImmutableAcrossMutations ==
  /\ nodeAlive[baselineRoot]
  /\ nodeMap[baselineRoot] = baselineGhost
  /\ \A s \in SnapSlots :
       snapValid[s] =>
         /\ snapRoot[s] \in NodeIds
         /\ nodeAlive[snapRoot[s]]
         /\ nodeMap[snapRoot[s]] = snapGhost[s]

Init ==
  /\ nodeAlive = [n \in NodeIds |-> n = 1]
  /\ nodeRc = [n \in NodeIds |-> IF n = 1 THEN 2 ELSE 0] \* liveRoot + baselineRoot share node 1
  /\ nodeMap = [n \in NodeIds |-> EmptyMap]
  /\ liveRoot = 1
  /\ baselineRoot = 1
  /\ baselineGhost = EmptyMap
  /\ baselineVer = 0
  /\ snapValid = [s \in SnapSlots |-> FALSE]
  /\ snapRoot = [s \in SnapSlots |-> 0]
  /\ snapGhost = [s \in SnapSlots |-> EmptyMap]
  /\ snapVer = [s \in SnapSlots |-> 0]
  /\ version = 0
  /\ epoch = 0

FirstFreeNode ==
  CHOOSE n \in NodeIds : ~nodeAlive[n] /\ \A m \in NodeIds : (~nodeAlive[m] => n <= m)

ClearIfDead(mapFn, n, nextRc) ==
  IF nextRc = 0 THEN [mapFn EXCEPT ![n] = EmptyMap] ELSE mapFn

\* Internal helper: write newMap into liveRoot in-place when rc=1, or CoW-fork when rc>1
MutateLiveMap(newMap) ==
  IF nodeRc[liveRoot] = 1 THEN
    /\ nodeMap' = [nodeMap EXCEPT ![liveRoot] = newMap]
    /\ UNCHANGED <<nodeAlive, nodeRc, liveRoot>>
  ELSE
    /\ \E n \in NodeIds : ~nodeAlive[n]
    /\ LET fresh == FirstFreeNode IN
       /\ nodeAlive' = [nodeAlive EXCEPT ![fresh] = TRUE]
       /\ nodeRc' = [nodeRc EXCEPT ![liveRoot] = @ - 1, ![fresh] = 1]
       /\ nodeMap' = [nodeMap EXCEPT ![fresh] = newMap]
       /\ liveRoot' = fresh

Upsert(k, v) ==
  IF nodeMap[liveRoot][k] = v THEN
    \* No-op write optimization (`store.rs:4863`): identical value neither bumps version nor forks
    UNCHANGED vars
  ELSE
    /\ version < MaxVersion
    /\ MutateLiveMap([nodeMap[liveRoot] EXCEPT ![k] = v])
    /\ version' = version + 1
    /\ UNCHANGED <<baselineRoot, baselineGhost, baselineVer, snapValid, snapRoot, snapGhost, snapVer, epoch>>

Remove(k) ==
  /\ nodeMap[liveRoot][k] # NoneVal
  /\ version < MaxVersion
  /\ MutateLiveMap([nodeMap[liveRoot] EXCEPT ![k] = NoneVal])
  /\ version' = version + 1
  /\ UNCHANGED <<baselineRoot, baselineGhost, baselineVer, snapValid, snapRoot, snapGhost, snapVer, epoch>>

\* Root refcount snapshot; overwriting an existing slot releases its previous root first
Checkpoint(s) ==
  LET oldValid == snapValid[s]
      oldRoot  == snapRoot[s] IN
  IF oldValid /\ oldRoot = liveRoot THEN
    /\ snapGhost' = [snapGhost EXCEPT ![s] = nodeMap[liveRoot]]
    /\ snapVer' = [snapVer EXCEPT ![s] = version]
    /\ UNCHANGED <<nodeAlive, nodeRc, nodeMap, liveRoot, baselineRoot, baselineGhost, baselineVer,
                   snapValid, snapRoot, version, epoch>>
  ELSE IF oldValid THEN
    LET oldNextRc == nodeRc[oldRoot] - 1 IN
    /\ nodeRc' = [nodeRc EXCEPT ![oldRoot] = oldNextRc, ![liveRoot] = @ + 1]
    /\ nodeAlive' = [nodeAlive EXCEPT ![oldRoot] = (oldNextRc > 0)]
    /\ nodeMap' = ClearIfDead(nodeMap, oldRoot, oldNextRc)
    /\ snapRoot' = [snapRoot EXCEPT ![s] = liveRoot]
    /\ snapGhost' = [snapGhost EXCEPT ![s] = nodeMap[liveRoot]]
    /\ snapVer' = [snapVer EXCEPT ![s] = version]
    /\ UNCHANGED <<liveRoot, baselineRoot, baselineGhost, baselineVer, snapValid, version, epoch>>
  ELSE
    /\ nodeRc' = [nodeRc EXCEPT ![liveRoot] = @ + 1]
    /\ snapValid' = [snapValid EXCEPT ![s] = TRUE]
    /\ snapRoot' = [snapRoot EXCEPT ![s] = liveRoot]
    /\ snapGhost' = [snapGhost EXCEPT ![s] = nodeMap[liveRoot]]
    /\ snapVer' = [snapVer EXCEPT ![s] = version]
    /\ UNCHANGED <<nodeAlive, nodeMap, liveRoot, baselineRoot, baselineGhost, baselineVer, version, epoch>>

Restore(s) ==
  /\ snapValid[s]
  /\ epoch < MaxEpoch
  /\ LET target == snapRoot[s] IN
     /\ IF target = liveRoot THEN
          UNCHANGED <<nodeAlive, nodeRc, nodeMap, liveRoot>>
        ELSE
          LET oldNextRc == nodeRc[liveRoot] - 1 IN
          /\ nodeRc' = [nodeRc EXCEPT ![liveRoot] = oldNextRc, ![target] = @ + 1]
          /\ nodeAlive' = [nodeAlive EXCEPT ![liveRoot] = (oldNextRc > 0)]
          /\ nodeMap' = ClearIfDead(nodeMap, liveRoot, oldNextRc)
          /\ liveRoot' = target
     /\ version' = snapVer[s]
     /\ epoch' = epoch + 1
     /\ UNCHANGED <<baselineRoot, baselineGhost, baselineVer, snapValid, snapRoot, snapGhost, snapVer>>

Rebaseline ==
  /\ (baselineRoot # liveRoot \/ baselineVer # version)
  /\ IF baselineRoot = liveRoot THEN
       /\ baselineVer' = version
       /\ UNCHANGED <<nodeAlive, nodeRc, nodeMap, baselineRoot, baselineGhost>>
     ELSE
       LET oldBase == baselineRoot
           oldNextRc == nodeRc[oldBase] - 1 IN
       /\ nodeRc' = [nodeRc EXCEPT ![oldBase] = oldNextRc, ![liveRoot] = @ + 1]
       /\ nodeAlive' = [nodeAlive EXCEPT ![oldBase] = (oldNextRc > 0)]
       /\ nodeMap' = ClearIfDead(nodeMap, oldBase, oldNextRc)
       /\ baselineRoot' = liveRoot
       /\ baselineGhost' = nodeMap[liveRoot]
       /\ baselineVer' = version
  /\ UNCHANGED <<liveRoot, snapValid, snapRoot, snapGhost, snapVer, version, epoch>>

ResetState ==
  /\ epoch < MaxEpoch
  /\ IF baselineRoot = liveRoot THEN
       UNCHANGED <<nodeAlive, nodeRc, nodeMap, liveRoot>>
     ELSE
       LET oldNextRc == nodeRc[liveRoot] - 1 IN
       /\ nodeRc' = [nodeRc EXCEPT ![liveRoot] = oldNextRc, ![baselineRoot] = @ + 1]
       /\ nodeAlive' = [nodeAlive EXCEPT ![liveRoot] = (oldNextRc > 0)]
       /\ nodeMap' = ClearIfDead(nodeMap, liveRoot, oldNextRc)
       /\ liveRoot' = baselineRoot
  /\ version' = baselineVer
  /\ epoch' = epoch + 1
  /\ UNCHANGED <<baselineRoot, baselineGhost, baselineVer, snapValid, snapRoot, snapGhost, snapVer>>

DeleteCheckpoint(s) ==
  /\ snapValid[s]
  /\ LET oldRoot == snapRoot[s]
         oldNextRc == nodeRc[oldRoot] - 1 IN
     /\ nodeRc' = [nodeRc EXCEPT ![oldRoot] = oldNextRc]
     /\ nodeAlive' = [nodeAlive EXCEPT ![oldRoot] = (oldNextRc > 0)]
     /\ nodeMap' = ClearIfDead(nodeMap, oldRoot, oldNextRc)
     /\ snapValid' = [snapValid EXCEPT ![s] = FALSE]
     /\ snapRoot' = [snapRoot EXCEPT ![s] = 0]
     /\ snapGhost' = [snapGhost EXCEPT ![s] = EmptyMap]
     /\ snapVer' = [snapVer EXCEPT ![s] = 0]
     /\ UNCHANGED <<liveRoot, baselineRoot, baselineGhost, baselineVer, version, epoch>>

Next ==
  \/ \E k \in Keys, v \in Vals : Upsert(k, v)
  \/ \E k \in Keys : Remove(k)
  \/ \E s \in SnapSlots : Checkpoint(s)
  \/ \E s \in SnapSlots : Restore(s)
  \/ Rebaseline
  \/ ResetState
  \/ \E s \in SnapSlots : DeleteCheckpoint(s)

Spec == Init /\ [][Next]_vars

====
