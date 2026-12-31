----------------------- MODULE PipelineDml -----------------------
\* Model admitted writes only. Updates preserve untouched keys and deletes remove the selected key.
\* A transactional insert conflict fails during ExecutePipeline, before any staged rows can be committed.
EXTENDS Naturals
CONSTANT Atomic, Last, Retry, Guard, Dedup
VARIABLES transactional, insert, deleting, original, targets, pos, staged, live, phase, badRead
vars == <<transactional, insert, deleting, original, targets, pos, staged, live, phase, badRead>>
Init == /\ badRead = FALSE
        /\ transactional \in BOOLEAN
        /\ insert \in BOOLEAN
        /\ deleting \in BOOLEAN /\ ~(insert /\ deleting)
        /\ original \in [1..2 -> {0, 3}]
        /\ targets \in [1..2 -> 1..2]
        /\ pos = 1 /\ staged = original /\ live = original /\ phase = "prepare"
Value(i) == IF deleting THEN 0 ELSE i
Prepare == /\ phase = "prepare" /\ pos <= 2
           /\ LET k == targets[pos] IN
              IF (insert /\ staged[k] # 0) \/ (transactional /\ deleting /\ staged[k] = 0
                  /\ ~(Dedup /\ pos = 2 /\ k = targets[1]))
              THEN /\ phase' = "failed" /\ UNCHANGED <<pos, staged, live>>
              ELSE /\ staged' = IF ~Last /\ pos = 2 /\ k = targets[1] THEN staged
                                ELSE [staged EXCEPT ![k] = Value(pos)]
                   /\ live' = IF transactional /\ Atomic THEN live ELSE staged'
                   /\ pos' = pos + 1 /\ UNCHANGED phase
Read == /\ transactional /\ phase = "prepare" /\ pos > 1
        /\ ~Guard /\ badRead' = TRUE
        /\ UNCHANGED <<pos, staged, live, phase>>
ReadSafety == ~badRead
Finish == /\ phase = "prepare" /\ pos = 3
          /\ phase' \in (IF transactional THEN {"committed", "rolledBack"} ELSE {"committed"})
          /\ live' = IF phase' = "committed" THEN staged ELSE original
          /\ UNCHANGED <<pos, staged>>
\* The first row is already visible when another transaction blocks row two.
Contend == /\ phase = "prepare" /\ ~transactional /\ pos = 2
           /\ phase' = IF Retry THEN "waiting" ELSE "aborted"
           /\ UNCHANGED <<pos, staged, live>>
Redispatch == /\ phase = "waiting"
              /\ phase' = "prepare" /\ pos' = 1
              /\ UNCHANGED <<staged, live>>
NoReplay == ~transactional /\ pos = 1 => live = original
Next == /\ UNCHANGED <<transactional, insert, deleting, original, targets>>
        /\ (Read \/ (/\ UNCHANGED badRead
                     /\ (Prepare \/ Finish \/ Contend \/ Redispatch \/ (phase \in {"committed", "failed", "rolledBack", "aborted"} /\ UNCHANGED vars))))
Conflict == \/ insert /\ (targets[1] = targets[2] \/ \E i \in 1..2 : original[targets[i]] # 0)
            \/ transactional /\ deleting /\ (\E i \in 1..2 : original[targets[i]] = 0)
Isolation == IF transactional THEN (phase # "committed" => live = original)
             ELSE /\ live = staged
                  /\ (pos = 2 => live = [original EXCEPT ![targets[1]] = Value(1)])
Outcome == /\ (phase = "failed" => Conflict)
           /\ (pos = 3 => ~Conflict)
           /\ (phase = "committed" => live = [k \in 1..2 |-> IF k = targets[2] THEN Value(2)
                                  ELSE IF k = targets[1] THEN Value(1) ELSE original[k]])
=================================================================
