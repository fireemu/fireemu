---- MODULE FunctionsInventoryHistory ----
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS MaxEvent, HistoryLimit, DeadLimit
Events == 1..MaxEvent
VARIABLES issued, pending, completed, terminalFailure, history, deadLetters
vars == <<issued, pending, completed, terminalFailure, history, deadLetters>>

Keep(seq, limit) ==
  IF Len(seq) <= limit THEN seq ELSE SubSeq(seq, Len(seq) - limit + 1, Len(seq))

Init ==
  /\ issued = 0
  /\ pending = {}
  /\ completed = <<>>
  /\ terminalFailure = <<>>
  /\ history = <<>>
  /\ deadLetters = <<>>

Admit ==
  /\ issued < MaxEvent
  /\ issued' = issued + 1
  /\ pending' = pending \cup {issued'}
  /\ UNCHANGED <<completed, terminalFailure, history, deadLetters>>

Complete(event, dead) ==
  /\ event \in pending
  /\ pending' = pending \ {event}
  /\ completed' = Append(completed, event)
  /\ terminalFailure' = IF dead THEN Append(terminalFailure, event) ELSE terminalFailure
  /\ history' = Keep(Append(history, event), HistoryLimit)
  /\ deadLetters' = IF dead THEN Keep(Append(deadLetters, event), DeadLimit) ELSE deadLetters
  /\ UNCHANGED issued

Reset ==
  /\ pending' = {}
  /\ UNCHANGED <<issued, completed, terminalFailure, history, deadLetters>>

Restore ==
  /\ pending' = {}
  /\ completed' = <<>>
  /\ terminalFailure' = <<>>
  /\ history' = <<>>
  /\ deadLetters' = <<>>
  /\ UNCHANGED issued

Next == Admit \/ (\E e \in Events, d \in BOOLEAN: Complete(e, d)) \/ Reset \/ Restore
Spec == Init /\ [][Next]_vars

OrderedRetention ==
  /\ history = Keep(completed, HistoryLimit)
  /\ deadLetters = Keep(terminalFailure, DeadLimit)
====
