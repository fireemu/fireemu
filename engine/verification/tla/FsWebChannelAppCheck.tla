-------------------------- MODULE FsWebChannelAppCheck --------------------------
EXTENDS Naturals, Sequences
CONSTANT Fault
VARIABLES phase, client, queue, delivered
vars == <<phase, client, queue, delivered>>
Init == /\ phase = "closed" /\ client = "owner" /\ queue = <<>> /\ delivered = <<>>
Open == /\ phase = "closed" /\ phase' = "active" /\ queue' = <<"data">> /\ UNCHANGED <<client, delivered>>
Replace == /\ phase = "active" /\ client' = "other" /\ phase' = "refused" /\ queue' = (IF Fault = "keepData" THEN Append(queue, "error") ELSE <<"error">>) /\ UNCHANGED delivered
Deliver == /\ Len(queue) > 0 /\ Len(delivered) = 0 /\ delivered' = <<[recipient |-> client, payload |-> Head(queue)]>> /\ queue' = Tail(queue) /\ UNCHANGED <<phase, client>>
Finish == /\ Len(delivered) = 1 /\ UNCHANGED vars
Next == Open \/ Replace \/ Deliver \/ Finish
NoForeignData == \A i \in DOMAIN delivered : delivered[i].recipient # "other" \/ delivered[i].payload # "data"
Spec == Init /\ [][Next]_vars
=============================================================================
