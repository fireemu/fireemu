------------------------- MODULE StorageResumableReplays -------------------------
EXTENDS Sequences

CONSTANT Fault
VARIABLES bytes, outcome
vars == <<bytes, outcome>>

Init == bytes = <<"a", "b">> /\ outcome = "active"

Duplicate ==
  /\ outcome = "active"
  /\ bytes' = IF Fault = "overwrite" THEN <<"X", "Y">> ELSE bytes
  /\ outcome' = "duplicate"

Overlap ==
  /\ outcome = "active"
  /\ bytes' = IF Fault = "overwrite" THEN <<"a", "X", "c">> ELSE Append(bytes, "c")
  /\ outcome' = "overlap"

Refuse ==
  /\ outcome = "active"
  /\ bytes' = IF Fault = "append_on_error" THEN Append(bytes, "X") ELSE bytes
  /\ outcome' = "refused"

Retry ==
  /\ outcome \in {"duplicate", "refused", "overlap"}
  /\ bytes' = IF outcome = "overlap" THEN Append(bytes, "d") ELSE bytes \o <<"c", "d">>
  /\ outcome' = "stored"

Done == outcome = "stored" /\ UNCHANGED vars
Next == Duplicate \/ Overlap \/ Refuse \/ Retry \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Retry)

PrefixPreserved == SubSeq(bytes, 1, 2) = <<"a", "b">>
RefusalPreservesProgress == outcome = "refused" => bytes = <<"a", "b">>
PublishedBytes == outcome = "stored" => bytes = <<"a", "b", "c", "d">>
=============================================================================
