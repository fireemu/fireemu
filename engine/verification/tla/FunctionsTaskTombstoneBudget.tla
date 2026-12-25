----------------- MODULE FunctionsTaskTombstoneBudget -----------------
EXTENDS Naturals, Sequences

CONSTANTS Limit, Bytes, EvictNewest, CoupleHistory
VARIABLES stored, expected, ordinary
vars == <<stored, expected, ordinary>>

Charge(entry) == IF entry = "short" THEN 2 ELSE 4
RECURSIVE Size(_), Fit(_), WrongFit(_)
Size(seq) == IF Len(seq) = 0 THEN 0 ELSE Charge(Head(seq)) + Size(Tail(seq))
Fit(seq) == IF Len(seq) > Limit \/ Size(seq) > Bytes THEN Fit(Tail(seq)) ELSE seq
WrongFit(seq) == IF Len(seq) > Limit \/ Size(seq) > Bytes THEN WrongFit(SubSeq(seq, 1, Len(seq) - 1)) ELSE seq

Init ==
  /\ stored = <<>>
  /\ expected = <<>>
  /\ ordinary = 0

Complete(size) ==
  /\ stored' = IF EvictNewest THEN WrongFit(Append(stored, size)) ELSE Fit(Append(stored, size))
  /\ expected' = Fit(Append(expected, size))
  /\ UNCHANGED ordinary

OrdinaryComplete ==
  /\ ordinary < 2
  /\ ordinary' = ordinary + 1
  /\ stored' = IF CoupleHistory /\ Len(stored) > 0 THEN Tail(stored) ELSE stored
  /\ UNCHANGED expected

Idle == UNCHANGED vars
Spec == Init /\ [][(\E size \in {"short", "long"} : Complete(size)) \/ OrdinaryComplete \/ Idle]_vars
OldestEvictedFirst == stored = expected
WithinLimits == Len(stored) <= Limit /\ Size(stored) <= Bytes
=============================================================================
