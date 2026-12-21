------------------------------ MODULE FsAdminReply ------------------------------
EXTENDS Naturals

(* An Admin request can encode a response before committing, or defer encoding until the REST result is available.
   The active frame has one owner at a time. An error or unsupported credential operation discards a cached frame. *)
VARIABLES phase, precommit, restOK, credentials, encodingOK, owner, attempts, result
vars == <<phase, precommit, restOK, credentials, encodingOK, owner, attempts, result>>

Init == /\ phase = "prepare"
        /\ precommit \in BOOLEAN
        /\ restOK \in BOOLEAN
        /\ credentials \in BOOLEAN
        /\ encodingOK \in BOOLEAN
        /\ owner = "none"
        /\ attempts = 0
        /\ result = "pending"

Prepare ==
    /\ phase = "prepare"
    /\ phase' = "dispatch"
    /\ attempts' = IF precommit THEN 1 ELSE 0
    /\ owner' = IF precommit /\ encodingOK THEN "context" ELSE "none"
    /\ UNCHANGED <<precommit, restOK, credentials, encodingOK, result>>

Dispatch ==
    LET ok == restOK /\ (~precommit \/ encodingOK)
        action == IF ~ok THEN 1 ELSE IF credentials THEN 2 ELSE IF owner = "context" THEN 3 ELSE 0
    IN /\ phase = "dispatch"
       /\ phase' = IF action = 0 THEN "encode" ELSE "done"
       /\ owner' = IF action = 3 THEN "caller" ELSE "none"
       /\ result' = CASE action = 1 -> "error"
                       [] action = 2 -> "unsupported"
                       [] action = 3 -> "success"
                       [] OTHER -> "pending"
       /\ UNCHANGED <<precommit, restOK, credentials, encodingOK, attempts>>

Encode ==
    /\ phase = "encode"
    /\ attempts' = attempts + 1
    /\ owner' = IF encodingOK THEN "caller" ELSE "none"
    /\ result' = IF encodingOK THEN "success" ELSE "error"
    /\ phase' = "done"
    /\ UNCHANGED <<precommit, restOK, credentials, encodingOK>>

Next == Prepare \/ Dispatch \/ Encode \/ (phase = "done" /\ UNCHANGED vars)

Safe ==
    /\ attempts \in 0..1
    /\ (owner = "caller") = (result = "success")
    /\ owner = "context" => (phase = "dispatch" /\ precommit /\ encodingOK)
    /\ phase = "done" =>
        /\ owner # "context"
        /\ result # "pending"
        /\ (result = "success") = (restOK /\ encodingOK /\ ~credentials)
        /\ (result = "unsupported") = (restOK /\ credentials /\ (~precommit \/ encodingOK))
        /\ (~restOK \/ (precommit /\ ~encodingOK)) => result = "error"
===============================================================================
