----------------------------- MODULE CliAuthArtifact -----------------------------
EXTENDS TLC

CONSTANT EarlyManifest
VARIABLES phase, input, target, occupancy, imported, ready, written, manifest, original
vars == <<phase, input, target, occupancy, imported, ready, written, manifest, original>>

Init ==
  /\ phase = "preflight"
  /\ input \in {"off", "valid", "invalid"}
  /\ target \in {"off", "new", "owned", "foreign"}
  /\ occupancy = target
  /\ imported = FALSE
  /\ ready = FALSE
  /\ written = {}
  /\ manifest = FALSE
  /\ original = (target \in {"owned", "foreign"})

Reject ==
  /\ phase = "preflight"
  /\ input = "invalid" \/ target = "foreign"
  /\ phase' = "failed"
  /\ UNCHANGED <<input, target, occupancy, imported, ready, written, manifest, original>>

Start ==
  /\ phase = "preflight"
  /\ input # "invalid" /\ target # "foreign"
  /\ phase' = "serving"
  /\ imported' = (input = "valid")
  /\ ready' = TRUE
  /\ UNCHANGED <<input, target, occupancy, written, manifest, original>>

ChangeTarget ==
  /\ phase \in {"serving", "writing"}
  /\ target \in {"new", "owned"} /\ occupancy = target
  /\ occupancy' = "foreign"
  /\ original' = TRUE
  /\ UNCHANGED <<phase, input, target, imported, ready, written, manifest>>

Terminate ==
  /\ phase = "serving"
  /\ phase' = "failed"
  /\ ready' = FALSE
  /\ UNCHANGED <<input, target, occupancy, imported, written, manifest, original>>

Exit ==
  /\ phase = "serving"
  /\ phase' = IF target = "off" THEN "done" ELSE "writing"
  /\ ready' = FALSE
  /\ UNCHANGED <<input, target, occupancy, imported, written, manifest, original>>

Write ==
  /\ phase = "writing"
  /\ \E file \in {"accounts", "config"} \ written :
       written' = written \cup {file}
  /\ UNCHANGED <<phase, input, target, occupancy, imported, ready, manifest, original>>

Publish ==
  /\ phase = "writing" /\ occupancy = target
  /\ EarlyManifest \/ written = {"accounts", "config"}
  /\ phase' = "done"
  /\ manifest' = TRUE
  /\ original' = FALSE
  /\ UNCHANGED <<input, target, occupancy, imported, ready, written>>

FailWrite ==
  /\ phase = "writing"
  /\ phase' = "failed"
  /\ UNCHANGED <<input, target, occupancy, imported, ready, written, manifest, original>>

Step == Reject \/ Start \/ Exit \/ ChangeTarget \/ Terminate \/ Write \/ Publish \/ FailWrite
Next == Step \/ ((phase = "failed" \/ phase = "done") /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Step)

ReadyRequiresImport == ready => phase = "serving" /\ (input = "valid" => imported)
OnlyCompleteArtifacts == manifest => occupancy = target /\ target \in {"new", "owned"} /\ written = {"accounts", "config"}
KeepOccupied == occupancy = "foreign" => original /\ ~manifest
KeepPriorUntilPublish == target = "owned" /\ ~manifest => original
Finished == <> (phase = "failed" \/ phase = "done")
=============================================================================
