------------------------- MODULE FunctionsPublicPublish -------------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES phase, batch, fanout, reserved, broker, outbox
vars == <<phase, batch, fanout, reserved, broker, outbox>>
Init == /\ phase = "prepare" /\ batch \in 1..3 /\ fanout \in 0..2
        /\ reserved = 0 /\ broker = 0 /\ outbox = 0
Prepare == /\ phase = "prepare" /\ phase' = "reserve"
           /\ UNCHANGED <<batch, fanout, broker, outbox, reserved>>
Reserve == /\ phase = "reserve" /\ reserved < batch * fanout
           /\ reserved' = reserved + 1
           /\ UNCHANGED <<batch, fanout, broker, outbox, phase>>
Abort == /\ phase \in {"prepare", "reserve"} /\ phase' = "aborted"
         /\ reserved' = 0 /\ outbox' = IF Fault THEN reserved ELSE 0
         /\ UNCHANGED <<batch, fanout, broker>>
Commit == /\ phase = "reserve" /\ reserved = batch * fanout
          /\ broker' = batch /\ outbox' = reserved /\ reserved' = 0
          /\ phase' = "committed" /\ UNCHANGED <<batch, fanout>>
Done == phase \in {"aborted","committed"} /\ UNCHANGED vars
Next == Prepare \/ Reserve \/ Abort \/ Commit \/ Done
Spec == Init /\ [][Next]_vars
Atomic == /\ broker = IF phase = "committed" THEN batch ELSE 0
          /\ outbox = broker * fanout
          /\ (phase # "reserve" => reserved = 0)
===============================================================================
