------------------------ MODULE StorageGcsAclMetadata ------------------------
EXTENDS Naturals

VARIABLES mode, metageneration, last
vars == <<mode, metageneration, last>>

Init ==
  /\ mode \in {"emulator", "strict"}
  /\ metageneration = 1
  /\ last = "read"

Insert(valid) ==
  /\ metageneration < 4
  /\ LET accepted == mode = "emulator" \/ valid IN
       /\ last' = IF accepted THEN "inserted" ELSE "refused"
       /\ metageneration' = IF accepted THEN metageneration + 1 ELSE metageneration
  /\ UNCHANGED mode

Read ==
  /\ last' = "read"
  /\ UNCHANGED <<mode, metageneration>>

Next == Read \/ \E valid \in BOOLEAN : Insert(valid)
Spec == Init /\ [][Next]_vars

MetadataTracksOutcome ==
  [][IF last' = "inserted" THEN metageneration' = metageneration + 1
                          ELSE metageneration' = metageneration]_vars
=============================================================================
