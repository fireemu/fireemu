-------------------------- MODULE StorageResumableSpill --------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES bytes, digest, phase, fileBytes, owners
vars == <<bytes, digest, phase, fileBytes, owners>>

Init ==
  /\ bytes = 0 /\ digest = 0 /\ fileBytes = 0
  /\ phase = "receiving" /\ owners = {}

Append ==
  /\ phase = "receiving" /\ bytes < 4
  /\ bytes' = bytes + 1 /\ digest' = bytes'
  /\ owners' = IF bytes' >= 2 THEN {"upload"} ELSE owners
  /\ fileBytes' = IF owners' = {} THEN 0 ELSE bytes'
  /\ UNCHANGED phase

DiskError ==
  /\ phase = "receiving"
  /\ bytes' = IF Fault = "advance_on_error" THEN bytes + 1 ELSE bytes
  /\ UNCHANGED <<digest, fileBytes, phase, owners>>

QuotaRollback ==
  /\ phase = "receiving" /\ bytes > 0
  /\ bytes' = bytes - 1 /\ digest' = bytes'
  /\ fileBytes' = IF owners = {} THEN 0 ELSE bytes'
  /\ UNCHANGED <<phase, owners>>

Finish ==
  /\ phase = "receiving"
  /\ phase' = "visible"
  /\ owners' = IF bytes >= 2 /\ Fault # "lost_owner" THEN {"object"} ELSE {}
  /\ fileBytes' = IF bytes >= 2 THEN fileBytes ELSE 0
  /\ UNCHANGED <<bytes, digest>>

Cancel ==
  /\ phase = "receiving"
  /\ phase' = "cancelled"
  /\ owners' = {} /\ fileBytes' = 0 /\ bytes' = 0 /\ digest' = 0

Remove ==
  /\ phase = "visible"
  /\ phase' = "deleted"
  /\ owners' = {} /\ fileBytes' = 0 /\ bytes' = 0 /\ digest' = 0

Done == phase \in {"cancelled", "deleted"} /\ UNCHANGED vars
Next == Append \/ DiskError \/ QuotaRollback \/ Finish \/ Cancel \/ Remove \/ Done
Spec == Init /\ [][Next]_vars
ProgressMatchesDigest == bytes = digest
FileOwnership ==
  /\ (phase = "receiving" /\ owners # {} => owners = {"upload"} /\ fileBytes = bytes)
  /\ (phase = "visible" /\ bytes >= 2 => owners = {"object"} /\ fileBytes = bytes)
  /\ (phase \in {"cancelled", "deleted"} => owners = {} /\ fileBytes = 0)
=============================================================================
