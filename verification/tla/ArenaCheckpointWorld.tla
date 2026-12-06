---- MODULE ArenaCheckpointWorld ----
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
  MaxAllocs,       \* Maximum bump allocations modeled (e.g., 4)
  CheckpointSlots  \* Set of named checkpoint identifiers (e.g., {"c1", "c2"})

VARIABLES
  offset,          \* Current bump cursor in [0..MaxAllocs]
  epoch,           \* Monotonically increasing epoch bumped on rollback
  baselineOff,     \* Baseline offset captured at startup or rebaseline()
  ckptValid,       \* [CheckpointSlots -> BOOLEAN]
  ckptOff,         \* [CheckpointSlots -> 0..MaxAllocs]
  ckptEpoch,       \* [CheckpointSlots -> Nat]
  memGen           \* Sequence of write generations at each allocated slot [1..offset]

vars == <<offset, epoch, baselineOff, ckptValid, ckptOff, ckptEpoch, memGen>>

TypeOK ==
  /\ offset \in 0..MaxAllocs
  /\ baselineOff \in 0..offset
  /\ epoch \in Nat
  /\ ckptValid \in [CheckpointSlots -> BOOLEAN]
  /\ ckptOff \in [CheckpointSlots -> 0..MaxAllocs]
  /\ ckptEpoch \in [CheckpointSlots -> Nat]
  /\ Len(memGen) = offset

\* Safety 1: Every valid checkpoint points within the currently live prefix [baselineOff..offset]
ValidCheckpointsInBounds ==
  \A id \in CheckpointSlots :
    ckptValid[id] => (baselineOff <= ckptOff[id] /\ ckptOff[id] <= offset)

\* Safety 2: No valid checkpoint can come from a discarded future branch with offset > current offset
NoDanglingCheckpoint ==
  \A id \in CheckpointSlots :
    ckptValid[id] => ckptEpoch[id] <= epoch

Init ==
  /\ offset = 0
  /\ epoch = 0
  /\ baselineOff = 0
  /\ ckptValid = [id \in CheckpointSlots |-> FALSE]
  /\ ckptOff = [id \in CheckpointSlots |-> 0]
  /\ ckptEpoch = [id \in CheckpointSlots |-> 0]
  /\ memGen = <<>>

\* Bump-allocate one slot in the arena
Alloc ==
  /\ offset < MaxAllocs
  /\ offset' = offset + 1
  /\ memGen' = Append(memGen, epoch)
  /\ UNCHANGED <<epoch, baselineOff, ckptValid, ckptOff, ckptEpoch>>

\* Record or overwrite a named checkpoint at the current cursor
TakeCheckpoint(id) ==
  /\ ckptValid' = [ckptValid EXCEPT ![id] = TRUE]
  /\ ckptOff' = [ckptOff EXCEPT ![id] = offset]
  /\ ckptEpoch' = [ckptEpoch EXCEPT ![id] = epoch]
  /\ UNCHANGED <<offset, epoch, baselineOff, memGen>>

\* Restore to a valid named checkpoint; invalidate any checkpoint strictly beyond target offset
RestoreCheckpoint(id) ==
  /\ ckptValid[id] = TRUE
  /\ epoch < MaxAllocs + 2
  /\ LET target == ckptOff[id] IN
     /\ offset' = target
     /\ epoch' = IF target < offset THEN epoch + 1 ELSE epoch
     /\ memGen' = SubSeq(memGen, 1, target)
     /\ ckptValid' = [k \in CheckpointSlots |->
                        IF ckptValid[k] /\ ckptOff[k] <= target THEN TRUE ELSE FALSE]
     /\ UNCHANGED <<baselineOff, ckptOff, ckptEpoch>>

\* Capture current state as the new baseline (world.rebaseline()); checkpoints below new baseline invalidate
Rebaseline ==
  /\ baselineOff < offset
  /\ baselineOff' = offset
  /\ ckptValid' = [k \in CheckpointSlots |->
                     IF ckptValid[k] /\ ckptOff[k] >= offset THEN TRUE ELSE FALSE]
  /\ UNCHANGED <<offset, epoch, ckptOff, ckptEpoch, memGen>>

\* Reset back to baselineOff (world.resetState()); invalidate checkpoints strictly above baselineOff
ResetState ==
  /\ epoch < MaxAllocs + 2
  /\ offset' = baselineOff
  /\ epoch' = IF baselineOff < offset THEN epoch + 1 ELSE epoch
  /\ memGen' = SubSeq(memGen, 1, baselineOff)
  /\ ckptValid' = [k \in CheckpointSlots |->
                     IF ckptValid[k] /\ ckptOff[k] <= baselineOff THEN TRUE ELSE FALSE]
  /\ UNCHANGED <<baselineOff, ckptOff, ckptEpoch>>

\* Explicit stutter at epoch bound so deadlock checking verifies all reachable states remain live or cleanly bounded
EpochBoundReached ==
  /\ epoch = MaxAllocs + 2
  /\ UNCHANGED vars

Next ==
  \/ Alloc
  \/ \E id \in CheckpointSlots : TakeCheckpoint(id)
  \/ \E id \in CheckpointSlots : RestoreCheckpoint(id)
  \/ Rebaseline
  \/ ResetState
  \/ EpochBoundReached

Spec == Init /\ [][Next]_vars

====
