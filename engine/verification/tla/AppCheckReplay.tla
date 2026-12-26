-------------------------- MODULE AppCheckReplay --------------------------
EXTENDS Naturals
CONSTANT Record
VARIABLES used, seen, saved, result, expected
vars == <<used, seen, saved, result, expected>>
Init == /\ used = FALSE /\ seen = FALSE /\ saved = <<FALSE, FALSE>>
        /\ result = FALSE /\ expected = FALSE
Consume == /\ result' = used /\ expected' = seen
           /\ used' = Record /\ seen' = TRUE /\ UNCHANGED saved
Capture == /\ saved' = <<used, seen>> /\ UNCHANGED <<used, seen, result, expected>>
Restore == /\ used' = saved[1] /\ seen' = saved[2] /\ UNCHANGED <<saved, result, expected>>
Reset == /\ used' = FALSE /\ seen' = FALSE /\ UNCHANGED <<saved, result, expected>>
Next == Consume \/ Capture \/ Restore \/ Reset
ReplayReported == result = expected
=============================================================================
