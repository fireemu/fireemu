------------------------ MODULE StorageCopyContentType ------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES source, original, edit, dest, outcome, phase, expected
vars == <<source, original, edit, dest, outcome, phase, expected>>

Default == "application/octet-stream"
Row(text, empty) == [text |-> text, empty |-> empty]
Unpack(row) == IF row.empty THEN "" ELSE IF row.text = "legacyMissing" THEN Default ELSE row.text
Pack(value) == IF value = "" THEN Row(Default, TRUE) ELSE Row(value, FALSE)
OldRows == {Row("legacyMissing", FALSE), Row("image/png", FALSE), Pack(""), Pack("long")}
Edits == {"omit", "nonString", "", "image/jpeg", "long", "control"}
Value(row, e) == CASE e = "omit" -> Unpack(row)
                   [] e = "nonString" -> Default
                   [] OTHER -> e

Init ==
  /\ source \in OldRows
  /\ original = source
  /\ edit \in Edits
  /\ dest = Row("prior", FALSE)
  /\ outcome = "pending"
  /\ phase = "before"
  /\ expected = "prior"

Copy ==
  /\ phase = "before"
  /\ expected' = IF edit = "control" THEN "prior" ELSE Value(source, edit)
  /\ outcome' = IF edit = "control" \/ (Fault = "length_limit" /\ edit = "long")
                 THEN "rejected" ELSE "accepted"
  /\ dest' = IF outcome' = "rejected" THEN dest
             ELSE IF Fault = "lose_empty" /\ edit = "" THEN Pack(Default)
             ELSE IF edit = "omit" THEN source ELSE Pack(Value(source, edit))
  /\ phase' = "copied"
  /\ source' = IF Fault = "rewrite_source" THEN dest' ELSE source
  /\ UNCHANGED <<original, edit>>

Read ==
  /\ phase = "copied"
  /\ phase' = "read"
  /\ UNCHANGED <<source, original, edit, dest, outcome, expected>>

Next == Copy \/ Read \/ (phase = "read" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

CopyAgrees ==
  /\ phase # "before" => Unpack(dest) = expected
  /\ phase # "before" => (outcome = "rejected") = (edit = "control")
SourcePreserved == source = original

=============================================================================
