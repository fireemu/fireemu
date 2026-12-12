---------------------------- MODULE RestoreReply ----------------------------
CONSTANT CopyName
VARIABLES phase, request, frame, reply
vars == <<phase, request, frame, reply>>
Init == /\ phase = "restored" /\ request = "snap" /\ frame = "" /\ reply = ""
Save == /\ phase = "restored" /\ phase' = "saved"
        /\ frame' = IF CopyName THEN request ELSE ""
        /\ UNCHANGED <<request, reply>>
Flush == /\ phase = "saved" /\ phase' = "flushed"
         /\ request' \in {"snap", "reused"} /\ UNCHANGED <<frame, reply>>
Restart == /\ phase = "flushed" /\ phase' \in {"ready", "failed"}
           /\ UNCHANGED <<request, frame, reply>>
Send == /\ phase = "ready" /\ phase' = "sent"
        /\ reply' = IF CopyName THEN frame ELSE request
        /\ UNCHANGED <<request, frame>>
Done == phase \in {"sent", "failed"} /\ UNCHANGED vars
Spec == Init /\ [][Save \/ Flush \/ Restart \/ Send \/ Done]_vars
CorrectName == reply = IF phase = "sent" THEN "snap" ELSE ""
=============================================================================
