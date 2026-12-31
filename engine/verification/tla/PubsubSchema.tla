---- MODULE PubsubSchema ----
EXTENDS Naturals, Sequences
CONSTANTS Atomic, DetachOnRestore
VARIABLES checked, delivered, batch, schema, attachment
vars == <<checked, delivered, batch, schema, attachment>>
Deleted == "_deleted-schema_"
Init == /\ checked = 0 /\ delivered = 0
        /\ batch \in {<<TRUE, FALSE, TRUE>>, <<TRUE, TRUE, TRUE>>}
        /\ schema = "rev1" /\ attachment = schema
Valid == \A i \in 1..Len(batch) : batch[i]
Check == /\ checked < Len(batch)
         /\ checked' = checked + 1
         /\ delivered' = IF Atomic THEN
                            IF checked' = Len(batch) /\ Valid /\ attachment = schema
                            THEN Len(batch) ELSE 0
                         ELSE IF batch[checked'] THEN delivered + 1 ELSE delivered
         /\ UNCHANGED <<batch, schema, attachment>>
Delete == /\ schema = "rev1" /\ schema' = "absent" /\ attachment' = Deleted
          /\ UNCHANGED <<batch, checked, delivered>>
Recreate == /\ schema = "absent" /\ schema' = "rev2"
            /\ UNCHANGED <<batch, checked, delivered, attachment>>
\* Restoring only the schema project may replace the referenced generation.
Restore == /\ schema = "rev1" /\ schema' \in {"absent", "rev2"}
           /\ attachment' = IF DetachOnRestore THEN Deleted ELSE attachment
           /\ UNCHANGED <<batch, checked, delivered>>
Next == Restore \/ Check \/ Delete \/ Recreate \/ (checked = Len(batch) /\ schema = "rev2" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
NoPartial == delivered = 0 \/ (checked = Len(batch) /\ Valid /\ delivered = Len(batch))
Detached == IF schema = "rev1" THEN attachment = schema ELSE attachment = Deleted
Complete == checked = Len(batch) /\ Valid /\ schema = "rev1" => delivered = Len(batch)
====
