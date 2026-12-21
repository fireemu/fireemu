---- MODULE StorageDefaultCapture ----

CONSTANTS FilterNamed, PublishOnFailure

Buckets == {"default", "reassignable"}
Values == {"absent", "first", "second"}
Empty == [bucket \in Buckets |-> "absent"]
NoSnapshot == [exists |-> FALSE, data |-> Empty]
Snapshot(data) == [exists |-> TRUE, data |-> data]

VARIABLES live, registered, saved, expectedSnapshot, expectedLive, lastStep
vars == <<live, registered, saved, expectedSnapshot, expectedLive, lastStep>>

Named(bucket) == registered /\ bucket = "reassignable"
DefaultView == [bucket \in Buckets |-> IF Named(bucket) THEN "absent" ELSE live[bucket]]
RestoreView(data) == [bucket \in Buckets |-> IF Named(bucket) THEN live[bucket] ELSE data[bucket]]

Init ==
  /\ live = Empty
  /\ registered = FALSE
  /\ saved = NoSnapshot
  /\ expectedSnapshot = NoSnapshot
  /\ expectedLive = live
  /\ lastStep = "init"

Write(bucket, value) ==
  /\ live' = [live EXCEPT ![bucket] = value]
  /\ lastStep' = "write"
  /\ UNCHANGED <<registered, saved, expectedSnapshot, expectedLive>>

(* Deletion wipes the named bucket before deregistration. Creation also clears the bucket it claims, including after a name is reused. *)
ChangeRegistration ==
  /\ registered' = ~registered
  /\ live' = [live EXCEPT !["reassignable"] = "absent"]
  /\ lastStep' = "registration"
  /\ UNCHANGED <<saved, expectedSnapshot, expectedLive>>

Capture(success) ==
  LET selected == IF FilterNamed THEN DefaultView ELSE live
  IN /\ saved' = IF success \/ (PublishOnFailure /\ saved.exists) THEN Snapshot(selected) ELSE saved
     /\ expectedSnapshot' = IF success THEN Snapshot(DefaultView) ELSE expectedSnapshot
     /\ expectedLive' = live
     /\ lastStep' = IF success THEN "capture" ELSE "oom"
     /\ UNCHANGED <<live, registered>>

Restore ==
  /\ saved.exists
  /\ live' = RestoreView(saved.data)
  /\ expectedLive' = RestoreView(expectedSnapshot.data)
  /\ lastStep' = "restore"
  /\ UNCHANGED <<registered, saved, expectedSnapshot>>

Next ==
  \/ \E bucket \in Buckets, value \in Values : Write(bucket, value)
  \/ ChangeRegistration
  \/ \E success \in BOOLEAN : Capture(success)
  \/ Restore

Spec == Init /\ [][Next]_vars

ScopedSnapshot == saved = expectedSnapshot
ScopedRestore == lastStep = "restore" => live = expectedLive
FailedCaptureUnchanged == lastStep = "oom" => (saved = expectedSnapshot /\ live = expectedLive)
====
