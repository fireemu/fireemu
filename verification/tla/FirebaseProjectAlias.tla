----------------------------- MODULE FirebaseProjectAlias -----------------------------
EXTENDS TLC
CONSTANTS SkipResolution, BindStale, PublishStale
VARIABLES configured, requested, alias, target, storage, phase, project, bound, ready
settings == <<configured, requested, alias, target, storage>>
vars == <<settings, phase, project, bound, ready>>

Fallback == IF requested THEN "literal" ELSE IF configured THEN "canonical" ELSE "builtIn"
Resolved == IF alias = "valid" THEN "mapped" ELSE Fallback

Init ==
  /\ configured \in BOOLEAN
  /\ requested \in BOOLEAN
  /\ alias \in {"missing", "valid", "invalid"}
  /\ target \in {"none", "mapped", "literal", "canonical", "builtIn"}
  /\ storage \in BOOLEAN
  /\ phase = "loaded" /\ project = "none" /\ bound = "none" /\ ready = "none"

Resolve ==
  /\ phase = "loaded"
  /\ phase' = IF alias = "invalid" THEN "refused" ELSE "resolved"
  /\ project' = IF SkipResolution /\ target = "none" THEN Fallback ELSE Resolved
  /\ UNCHANGED <<settings, bound, ready>>

Validate ==
  /\ phase = "resolved"
  /\ LET used == IF BindStale THEN Fallback ELSE project
     IN /\ phase' = IF target = "none" \/ target = used THEN "checked" ELSE "refused"
        /\ bound' = IF target = used /\ storage THEN used ELSE "none"
  /\ UNCHANGED <<settings, project, ready>>

Publish ==
  /\ phase = "checked"
  /\ phase' = "ready" /\ ready' = [id |-> project, gcloud |-> project, googleCloud |-> IF PublishStale THEN Fallback ELSE project]
  /\ UNCHANGED <<settings, project, bound>>

Stop ==
  /\ phase \in {"refused", "ready", "stopped"}
  /\ phase' = "stopped" /\ ready' = "none" /\ bound' = "none"
  /\ UNCHANGED <<settings, project>>

Next == Resolve \/ Validate \/ Publish \/ Stop
Selection == /\ phase # "ready" => ready = "none"
             /\ phase = "ready" => ready.id = Resolved /\ alias # "invalid"
ProjectVariables == phase = "ready" => ready.id = ready.gcloud /\ ready.id = ready.googleCloud
TargetAgreement == /\ phase \in {"checked", "ready"} => target = "none" \/ target = Resolved
                   /\ phase = "refused" => alias = "invalid" \/ (target # "none" /\ target # Resolved)
                   /\ bound # "none" => storage /\ bound = Resolved /\ bound = target
                   /\ phase = "ready" /\ storage /\ target # "none" => bound = ready.id
=========================================================================================
