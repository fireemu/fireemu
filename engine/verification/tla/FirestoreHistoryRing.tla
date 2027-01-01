---- MODULE FirestoreHistoryRing ----
EXTENDS Naturals, Sequences, Integers
CONSTANT Bug
VARIABLES ring, head, log, pin
vars == <<ring, head, log, pin>>
Cap == 5
Init == /\ ring = [i \in 0..4 |-> 0]
        /\ head = 0 /\ log = <<0>> /\ pin = 0
Next == /\ Len(log) < 8
        /\ \E delta \in {1, 3, 4} :
            LET now == log[Len(log)] + delta
                kept == SelectSeq(log, LAMBDA t : t > now - 3)
                drop == Len(log) - Len(kept) - IF Len(kept) < Len(log) THEN 1 ELSE 0
                size == Len(log) - drop
                old == IF Len(log) = 1 THEN 1 ELSE
                         CHOOSE j \in 1..Len(log) : log[j] = ring[head]
            IN /\ log' = Append(log, now)
               /\ head' = IF Bug = 1 THEN head ELSE (head + drop + 1 - old) % Cap
               /\ ring' = [ring EXCEPT ![(head' + size) % Cap] = now]
               /\ pin' = IF Bug = 2 /\ drop >= old THEN now ELSE pin
Spec == Init /\ [][Next]_vars
Window == LET past == SelectSeq(log, LAMBDA t : t <= log[Len(log)] - 3)
              first == IF Len(past) = 0 THEN 1 ELSE Len(past)
          IN \A j \in first..Len(log) : ring[(head + j - first) % Cap] = log[j]
Pinned == pin = 0
====
