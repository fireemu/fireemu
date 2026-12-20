----------------------------- MODULE CelConstantIndex -----------------------------
EXTENDS Naturals, Sequences, FiniteSets

\* Numeric constants do not carry a string key. Keys model different buffer and length pairs, including empty slices.
Number == 0
Keys == 1..4
Inputs == Keys \cup {Number}
Capacity == 3
Slots == 1..Capacity
Limit == 4

VARIABLES items, table, off
vars == <<items, table, off>>
Init == /\ items = <<>> /\ table = [i \in Slots |-> 0] /\ off = FALSE

\* Every key collides at the last slot, forcing a wrap around the table.
Slot(j) == ((Capacity - 1 + j) % Capacity) + 1
Linear(k) ==
  LET hits == {i \in 1..Len(items) : items[i] = k} IN
  IF hits = {} THEN 0 ELSE CHOOSE i \in hits : \A j \in hits : i <= j

RECURSIVE Probe(_, _)
Probe(k, j) ==
  IF j >= Capacity THEN 0
  ELSE LET id == table[Slot(j)] IN
       IF id = 0 THEN 0 ELSE IF items[id] = k THEN id ELSE Probe(k, j + 1)
Lookup(k) == IF off THEN Linear(k) ELSE Probe(k, 0)

AppendConstant(k, allocated) ==
  /\ Len(items) < Limit
  /\ IF k # Number /\ Lookup(k) # 0 THEN UNCHANGED vars
     ELSE /\ items' = Append(items, k)
          /\ IF k = Number \/ off THEN UNCHANGED <<table, off>>
             ELSE LET free == {j \in 0..(Capacity - 1) : table[Slot(j)] = 0} IN
                  IF ~allocated \/ free = {} THEN /\ off' = TRUE /\ UNCHANGED table
                  ELSE LET first == CHOOSE i \in free : \A j \in free : i <= j IN
                       /\ table' = [table EXCEPT ![Slot(first)] = Len(items) + 1]
                       /\ off' = FALSE

Next == (\E k \in Inputs, ok \in BOOLEAN : AppendConstant(k, ok)) \/ (Len(items) = Limit /\ UNCHANGED vars)
Representation ==
  /\ table \in [Slots -> 0..Len(items)]
  /\ \A i \in Slots : table[i] # 0 => items[table[i]] \in Keys
  /\ \A k \in Keys : Cardinality({i \in 1..Len(items) : items[i] = k}) <= 1
FirstMatch == \A k \in Keys : Lookup(k) = Linear(k)
====================================================================================
