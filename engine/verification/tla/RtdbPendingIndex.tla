---- MODULE RtdbPendingIndex ----
EXTENDS Naturals

\* A deletion leaves a tombstone. Rolling back an append also leaves one.
CONSTANT SkipSmall
VARIABLES live, used, cap, hashed, action, previous
vars == <<live, used, cap, hashed, action, previous>>
Init == /\ live = 0 /\ used = 0 /\ cap = 0 /\ hashed = FALSE
        /\ action = "none" /\ previous = FALSE

Capacity(count) == IF count < 8 THEN 16 ELSE IF count < 16 THEN 32 ELSE 64
Room == (live < 7 /\ (SkipSmall \/ cap = 0)) \/ (cap > 0 /\ 2 * (used + 1) <= cap)

Append == /\ action = "none" /\ live < 16
          /\ live' = live + 1
          /\ cap' = IF Room THEN cap ELSE Capacity(live)
          /\ used' = IF cap' = 0 THEN 0 ELSE IF Room THEN used + 1 ELSE live + 1
          /\ hashed' = (hashed \/ live' >= 5)
          /\ action' = "append" /\ previous' = hashed
Remove == /\ action = "none" /\ live > 0
          /\ live' = live - 1 /\ UNCHANGED <<used, cap>>
          /\ hashed' = (hashed /\ live' > 0)
          /\ action' = "remove" /\ previous' = hashed
Commit == /\ action # "none" /\ action' = "none" /\ previous' = FALSE
          /\ UNCHANGED <<live, used, cap, hashed>>
UndoAppend == /\ action = "append" /\ live' = live - 1 /\ UNCHANGED <<used, cap>>
              /\ hashed' = previous /\ previous' = FALSE /\ action' = "none"
UndoRemove == /\ action = "remove" /\ live' = live + 1
              /\ IF cap = 0 THEN UNCHANGED <<cap, used>>
                 ELSE IF 2 * (used + 1) <= cap THEN /\ cap' = cap /\ used' = used + 1
                 ELSE \/ /\ cap' = Capacity(live') /\ used' = live'
                      \/ /\ cap' = 0 /\ used' = 0
              /\ hashed' = previous /\ previous' = FALSE /\ action' = "none"
Replace == /\ action = "none" /\ live' = 0 /\ used' = 0 /\ cap' = 0 /\ hashed' = FALSE
           /\ action' = "none" /\ previous' = FALSE
Next == Append \/ Remove \/ Commit \/ UndoAppend \/ UndoRemove \/ Replace
HalfFull == IF cap = 0 THEN used = 0 ELSE live <= used /\ 2 * used <= cap
Safe == /\ live \in 0..16 /\ cap \in {0, 16, 32, 64}
        /\ (live = 0 => ~hashed) /\ (live >= 5 => hashed)
        /\ (action = "append" => live > 0) /\ (action = "remove" => live < 16)
====
