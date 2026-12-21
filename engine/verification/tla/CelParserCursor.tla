----------------------------- MODULE CelParserCursor -----------------------------
EXTENDS Naturals, Sequences, FiniteSets

\* One ASCII byte, a newline and a two-byte scalar. Cursors are byte offsets between 0 and Len(Source).
Source == <<65, 10, 194, 128>>
Offsets == 0..Len(Source)
StartsColumn(b) == b < 128 \/ b >= 192

RECURSIVE Advance(_, _, _, _)
Advance(i, stop, line, col) ==
  IF i >= stop THEN <<line, col>>
  ELSE LET b == Source[i + 1] IN
       IF b = 10 THEN Advance(i + 1, stop, line + 1, 0)
       ELSE Advance(i + 1, stop, line, IF StartsColumn(b) THEN col + 1 ELSE col)

\* The production loop splits probing into two contiguous ranges. The oracle below uses modular order instead.
Capacity == 3
Slots == 0..(Capacity - 1)
Tables == [Slots -> 0..1]
RECURSIVE FirstFree(_, _, _)
FirstFree(table, i, stop) ==
  IF i >= stop THEN Capacity
  ELSE IF table[i] = 0 THEN i ELSE FirstFree(table, i + 1, stop)
Probe(table, start) ==
  LET at == FirstFree(table, start, Capacity) IN
  IF at < Capacity THEN at ELSE FirstFree(table, 0, start)

VARIABLES pos, line, col, error, first, slots, before, start, placed
vars == <<pos, line, col, error, first, slots, before, start, placed>>
NoError == <<0, 0>>

Init ==
  /\ pos = 0 /\ line = 0 /\ col = 0
  /\ error = NoError /\ first = NoError
  /\ slots \in Tables /\ before = slots /\ start = 0 /\ placed = Capacity + 1

Move(to) ==
  /\ pos' = to
  /\ LET pair == IF to < pos THEN Advance(0, to, 0, 0) ELSE Advance(pos, to, line, col) IN
     /\ line' = pair[1] /\ col' = pair[2]
  /\ UNCHANGED <<error, first, slots, before, start, placed>>

Fail(code) ==
  /\ error' = IF error[1] = 0 THEN <<code, pos>> ELSE error
  /\ first' = IF first = NoError THEN <<code, pos>> ELSE first
  /\ UNCHANGED <<pos, line, col, slots, before, start, placed>>

Insert(base) ==
  /\ start' = base /\ before' = slots
  /\ placed' = Probe(slots, base)
  /\ slots' = IF placed' = Capacity THEN slots ELSE [slots EXCEPT ![placed'] = 1]
  /\ UNCHANGED <<pos, line, col, error, first>>

Next == (\E to \in Offsets : Move(to)) \/ (\E code \in 1..2 : Fail(code)) \/ (\E base \in Slots : Insert(base))
Cursor ==
  /\ pos \in Offsets
  /\ line = Cardinality({i \in 1..pos : Source[i] = 10})
  /\ col = Cardinality({i \in 1..pos : StartsColumn(Source[i]) /\ (\A k \in i..pos : Source[k] # 10)})
  /\ line <= pos /\ col <= pos
FirstFailure == error = first
Distance(i) == (i + Capacity - start) % Capacity
Placement ==
  /\ slots \in Tables
  /\ CASE placed = Capacity + 1 -> slots = before
       [] placed = Capacity -> slots = before /\ (\A i \in Slots : before[i] # 0)
       [] OTHER -> /\ placed \in Slots /\ before[placed] = 0
                   /\ slots = [before EXCEPT ![placed] = 1]
                   /\ \A i \in Slots : Distance(i) < Distance(placed) => before[i] # 0
=================================================================================
