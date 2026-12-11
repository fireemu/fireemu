---- MODULE ArenaAsanBlocks ----
\* ASan builds of `native/base/femu_arena.c` back every allocation with its own heap block, recorded
\* as (start offset, live) in allocation order. A rewind (restore / reset_state) frees exactly the
\* blocks that start at or after the target offset, and destroy frees the rest. The logical cursor,
\* checkpoints and baseline are the ones of `ArenaCheckpointWorld.tla` (offsets only).
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
  MaxOff,          \* Bound on the logical cursor
  MaxAllocs,       \* Bound on allocations over the whole run
  Sizes,           \* Reserved sizes of one allocation (>= 1; a size-0 request reserves 1)
  Names,           \* Checkpoint names
  KeepAtTarget     \* Bug variant: a rewind keeps the block that starts exactly at the target

VARIABLES
  offset,          \* Logical cursor (`total_used`)
  baseline,        \* `baseline_off`
  ckpt,            \* [Names -> 0..MaxOff \cup {-1}] (-1 = invalid)
  blocks,          \* Sequence of [start |-> n, size |-> s, live |-> BOOLEAN] in allocation order
  freed,           \* Number of frees performed per block position (double free detection)
  destroyed

vars == <<offset, baseline, ckpt, blocks, freed, destroyed>>

None == MaxOff + 1

Init ==
  /\ offset = 0
  /\ baseline = 0
  /\ ckpt = [n \in Names |-> None]
  /\ blocks = <<>>
  /\ freed = <<>>
  /\ destroyed = FALSE

Alloc(s) ==
  /\ ~destroyed
  /\ offset + s <= MaxOff
  /\ Len(blocks) < MaxAllocs
  /\ blocks' = Append(blocks, [start |-> offset, size |-> s, live |-> TRUE, freedAt |-> None])
  /\ freed' = Append(freed, 0)
  /\ offset' = offset + s
  /\ UNCHANGED <<baseline, ckpt, destroyed>>

Checkpoint(n) ==
  /\ ~destroyed
  /\ ckpt' = [ckpt EXCEPT ![n] = offset]
  /\ UNCHANGED <<offset, baseline, blocks, freed, destroyed>>

\* Pops live blocks from the end while their start is at or after the target (the C loop).
Drop(b, target) ==
  IF KeepAtTarget THEN b.start > target ELSE b.start >= target

Rewind(target) ==
  /\ blocks' = [i \in 1..Len(blocks) |->
                 IF blocks[i].live /\ Drop(blocks[i], target)
                 THEN [blocks[i] EXCEPT !.live = FALSE, !.freedAt = target] ELSE blocks[i]]
  /\ freed' = [i \in 1..Len(freed) |->
                 IF blocks[i].live /\ Drop(blocks[i], target) THEN freed[i] + 1 ELSE freed[i]]
  /\ offset' = target
  /\ ckpt' = [n \in Names |-> IF ckpt[n] # None /\ ckpt[n] <= target THEN ckpt[n] ELSE None]

Restore(n) ==
  /\ ~destroyed
  /\ ckpt[n] # None
  /\ baseline <= ckpt[n] /\ ckpt[n] <= offset
  /\ Rewind(ckpt[n])
  /\ UNCHANGED <<baseline, destroyed>>

Reset ==
  /\ ~destroyed
  /\ Rewind(baseline)
  /\ UNCHANGED <<baseline, destroyed>>

Rebaseline ==
  /\ ~destroyed
  /\ baseline' = offset
  /\ ckpt' = [n \in Names |-> IF ckpt[n] # None /\ ckpt[n] >= offset THEN ckpt[n] ELSE None]
  /\ UNCHANGED <<offset, blocks, freed, destroyed>>

Destroy ==
  /\ ~destroyed
  /\ blocks' = [i \in 1..Len(blocks) |-> [blocks[i] EXCEPT !.live = FALSE]]
  /\ freed' = [i \in 1..Len(freed) |-> IF blocks[i].live THEN freed[i] + 1 ELSE freed[i]]
  /\ destroyed' = TRUE
  /\ UNCHANGED <<offset, baseline, ckpt>>

Next ==
  \/ \E s \in Sizes : Alloc(s)
  \/ \E n \in Names : Checkpoint(n) \/ Restore(n)
  \/ Reset
  \/ Rebaseline
  \/ Destroy
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

\* No block outlives a rewind past its start: every live block lies inside [0, offset).
LiveIsPrefix ==
  \A i \in 1..Len(blocks) :
    blocks[i].live => blocks[i].start + blocks[i].size <= offset

\* A rewind frees only blocks at or after its target: nothing still inside the kept prefix is freed.
FreedOnlyPast ==
  \A i \in 1..Len(blocks) :
    blocks[i].freedAt # None => blocks[i].freedAt <= blocks[i].start

\* The logical prefix [0, offset) is fully backed by live blocks (no gap left by an early free).
PrefixBacked ==
  ~destroyed =>
    LET live == {i \in 1..Len(blocks) : blocks[i].live}
        covered == UNION {{blocks[i].start + k : k \in 0..(blocks[i].size - 1)} : i \in live}
    IN covered = 0..(offset - 1)

\* Live blocks never overlap and sit in allocation order, so the blocks a rewind drops are the last
\* live ones and the C vector only pops from its end.
Ordered ==
  \A i \in 1..Len(blocks) : \A j \in 1..Len(blocks) :
    (i < j /\ blocks[i].live /\ blocks[j].live) => blocks[i].start + blocks[i].size <= blocks[j].start

NoDoubleFree == \A i \in 1..Len(freed) : freed[i] <= 1

AllFreedAfterDestroy == destroyed => \A i \in 1..Len(blocks) : ~blocks[i].live

====
