------------------------ MODULE StorageOptionalText ------------------------
CONSTANT Collapse
VARIABLES expected, present, value, phase, record
Text == {"", "text"}
Members == Text \cup {"null", "number", "omitted"}

Init ==
  /\ expected = "absent"
  /\ present = FALSE
  /\ value = ""
  /\ phase = "ready"
  /\ record = "absent"

Update(member, replace) ==
  /\ phase = "ready"
  /\ expected' = IF member \in Text THEN member
                 ELSE IF member = "omitted" /\ ~replace THEN expected ELSE "absent"
  /\ present' = IF member = "omitted" THEN present /\ ~replace ELSE member \in Text
  /\ value' = IF member = "omitted" /\ ~replace THEN value
              ELSE IF member \in Text THEN member ELSE ""
  /\ phase' = "updated"
  /\ UNCHANGED record

Save ==
  /\ phase = "updated"
  /\ record' = IF present /\ (~Collapse \/ value # "") THEN value ELSE "absent"
  /\ phase' = "saved"
  /\ UNCHANGED <<expected, present, value>>

Reopen ==
  /\ phase = "saved"
  /\ present' = (record \in Text)
  /\ value' = IF record \in Text THEN record ELSE ""
  /\ phase' = "ready"
  /\ UNCHANGED <<expected, record>>

Next == (\E member \in Members, replace \in BOOLEAN : Update(member, replace)) \/ Save \/ Reopen

ReadsMatch ==
  /\ (IF present THEN value ELSE "absent") = expected
  /\ (IF present THEN value ELSE "identity") = (IF expected = "absent" THEN "identity" ELSE expected)
=============================================================================
