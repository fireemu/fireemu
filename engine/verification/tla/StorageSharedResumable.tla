------------------------- MODULE StorageSharedResumable -------------------------
EXTENDS Naturals

CONSTANT Fault
Listeners == {"dedicated", "shared"}
VARIABLES phase, owner, bytes, start, receiver, framing, result
vars == <<phase, owner, bytes, start, receiver, framing, result>>

Init ==
  /\ phase = "empty" /\ owner = "none" /\ bytes = 0
  /\ start = "none" /\ receiver = "none" /\ framing = "none" /\ result = "none"

Start ==
  /\ phase = "empty"
  /\ start' \in Listeners
  /\ phase' = "active"
  /\ UNCHANGED <<owner, bytes, receiver, framing, result>>

Append ==
  /\ phase = "active"
  /\ receiver' \in Listeners /\ framing' \in {"length", "chunked"}
  /\ IF Fault = "reject_shared_chunked" /\ receiver' = "shared" /\ framing' = "chunked"
       THEN /\ phase' = "refused" /\ result' = "refused" /\ UNCHANGED <<owner, bytes>>
       ELSE /\ phase' = "spilled" /\ result' = "stored_prefix" /\ bytes' = 1 /\ owner' = "upload"
  /\ UNCHANGED start

Finish ==
  /\ phase = "spilled"
  /\ phase' = "published" /\ result' = "final"
  /\ bytes' = 2 /\ owner' = "object"
  /\ UNCHANGED <<start, receiver, framing>>

Cancel ==
  /\ phase = "spilled"
  /\ phase' = "cancelled" /\ result' = "cancel"
  /\ IF Fault = "leave_shared_file" /\ receiver = "shared"
       THEN UNCHANGED <<owner, bytes>>
       ELSE /\ owner' = "none" /\ bytes' = 0
  /\ UNCHANGED <<start, receiver, framing>>

Done == phase \in {"published", "cancelled", "refused"} /\ UNCHANGED vars

Next == Start \/ Append \/ Finish \/ Cancel \/ Done
Spec == Init /\ [][Next]_vars
SharedChunkedAccepted == receiver = "shared" /\ framing = "chunked" => result # "refused"
CancelledReleasesFile == phase = "cancelled" => (owner = "none" /\ bytes = 0)
PublishedHasContent == phase = "published" => (owner = "object" /\ bytes = 2)
=============================================================================
