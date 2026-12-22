---- MODULE CliInit ----
EXTENDS Naturals
VARIABLES allowed, count, phase, written
vars == <<allowed, count, phase, written>>
Init == /\ allowed \in [1..2 -> BOOLEAN]
        /\ count \in 1..2
        /\ phase = "check"
        /\ written = 0
Next == \/ /\ phase = "check"
           /\ phase' = IF (\A i \in 1..count : allowed[i]) THEN "publish" ELSE "stop"
           /\ UNCHANGED <<allowed, count, written>>
        \/ /\ phase = "publish"
           /\ written' = written + 1
           /\ phase' = IF written' = count THEN "stop" ELSE "publish"
           /\ UNCHANGED <<allowed, count>>
        \/ /\ phase = "stop"
           /\ UNCHANGED vars
Safe == /\ written <= count
        /\ (written > 0 => (\A i \in 1..count : allowed[i]))
        /\ (phase = "stop" => written \in {0, count})
====
