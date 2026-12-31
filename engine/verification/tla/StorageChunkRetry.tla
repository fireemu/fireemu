---- MODULE StorageChunkRetry ----
EXTENDS Sequences
CONSTANT Rollback
VARIABLES phase, bytes
vars == <<phase, bytes>>
Init == /\ phase = "conflict" /\ bytes \in {<<>>, <<"prefix">>}
Reject == /\ phase = "conflict"
          /\ phase' = "412"
          /\ bytes' = IF Rollback THEN bytes ELSE Append(bytes, "AAAA")
Delete == /\ phase = "412" /\ phase' = "retry" /\ UNCHANGED bytes
RangeBytes == {bytes[i] : i \in DOMAIN bytes}
Retry == /\ phase = "retry"
         /\ phase' = "200"
         /\ bytes' = IF "AAAA" \in RangeBytes THEN bytes ELSE Append(bytes, "BBBB")
Next == Reject \/ Delete \/ Retry \/ (phase = "200" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
FreshBody == phase = "200" => bytes \in {<<"BBBB">>, <<"prefix", "BBBB">>}
====
