----------------------------- MODULE HpackTable -----------------------------
EXTENDS Naturals, Sequences

\* One connection, two equal-size insertions, then an indexed probe.
VARIABLES capacity, table, phase, reset, index, result
vars == <<capacity, table, phase, reset, index, result>>

Init ==
    /\ capacity \in {1, 2}
    /\ table = <<>>
    /\ phase = 0
    /\ reset = FALSE
    /\ index \in 62..64
    /\ result = "pending"

Insert ==
    /\ phase < 2
    /\ LET entry == IF phase = 0 THEN "a" ELSE "b"
           extended == <<entry>> \o table
       IN table' = IF Len(extended) > capacity THEN SubSeq(extended, 1, capacity) ELSE extended
    /\ reset' \in IF phase = 1 THEN BOOLEAN ELSE {FALSE}
    /\ phase' = phase + 1
    /\ UNCHANGED <<capacity, index, result>>

Probe ==
    /\ phase = 2
    /\ result' = IF index - 61 > Len(table) THEN "connection" ELSE table[index - 61]
    /\ phase' = 3
    /\ UNCHANGED <<capacity, table, reset, index>>

Next == Insert \/ Probe \/ (phase = 3 /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Bound == Len(table) <= capacity
ResetKeepsNewest == reset => table[1] = "b"
Lookup == phase = 3 => result = (IF index = 62 THEN "b"
    ELSE IF index = 63 /\ capacity = 2 THEN "a" ELSE "connection")
=============================================================================
