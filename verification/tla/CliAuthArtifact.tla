----------------------------- MODULE CliAuthArtifact -----------------------------
EXTENDS TLC

CONSTANT EarlyManifest
VARIABLES phase, input, target, imported, ready, written, manifest, original
vars == <<phase, input, target, imported, ready, written, manifest, original>>

Init ==
  /\ phase = "preflight"
  /\ input \in {"off", "valid", "invalid"}
  /\ target \in {"off", "new", "occupied"}
  /\ imported = FALSE
  /\ ready = FALSE
  /\ written = {}
  /\ manifest = FALSE
  /\ original = (target = "occupied")

Reject ==
  /\ phase = "preflight"
  /\ input = "invalid" \/ target = "occupied"
  /\ phase' = "failed"
  /\ UNCHANGED <<input, target, imported, ready, written, manifest, original>>

Start ==
  /\ phase = "preflight"
  /\ input # "invalid" /\ target # "occupied"
  /\ phase' = "serving"
  /\ imported' = (input = "valid")
  /\ ready' = TRUE
  /\ UNCHANGED <<input, target, written, manifest, original>>

Exit ==
  /\ phase = "serving"
  /\ phase' = IF target = "new" THEN "writing" ELSE "done"
  /\ ready' = FALSE
  /\ UNCHANGED <<input, target, imported, written, manifest, original>>

Write ==
  /\ phase = "writing"
  /\ \E file \in {"accounts", "config"} \ written :
       written' = written \cup {file}
  /\ UNCHANGED <<phase, input, target, imported, ready, manifest, original>>

Publish ==
  /\ phase = "writing"
  /\ EarlyManifest \/ written = {"accounts", "config"}
  /\ phase' = "done"
  /\ manifest' = TRUE
  /\ UNCHANGED <<input, target, imported, ready, written, original>>

FailWrite ==
  /\ phase = "writing"
  /\ phase' = "failed"
  /\ UNCHANGED <<input, target, imported, ready, written, manifest, original>>

Step == Reject \/ Start \/ Exit \/ Write \/ Publish \/ FailWrite
Next == Step \/ ((phase = "failed" \/ phase = "done") /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Step)

ReadyRequiresImport == ready => phase = "serving" /\ (input = "valid" => imported)
OnlyCompleteArtifacts == manifest => target = "new" /\ written = {"accounts", "config"}
KeepOccupied == target = "occupied" => original /\ ~manifest /\ ~ready
Finished == <> (phase = "failed" \/ phase = "done")
=============================================================================
