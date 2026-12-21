--------------------------- MODULE CliAuthDynamicProject ---------------------------
EXTENDS TLC

CONSTANT IgnorePrivacyOverride
Fields == {"privacy", "duplicates", "signup", "deletion"}
Defaults == [key \in Fields |-> FALSE]
VARIABLES live, supported, supplied, override, defaultPrivacy, prior, artifact, restored, phase
vars == <<live, supported, supplied, override, defaultPrivacy, prior, artifact, restored, phase>>

Init ==
  /\ live \in [Fields -> BOOLEAN]
  /\ supported \in BOOLEAN
  /\ supplied \in SUBSET Fields
  /\ override \in {"unspecified", "enabled", "disabled"}
  /\ defaultPrivacy \in BOOLEAN
  /\ prior \in {Defaults, [field \in Fields |-> TRUE]}
  /\ artifact = prior
  /\ restored = Defaults
  /\ phase = "running"

Publish ==
  /\ phase = "running" /\ supported
  /\ artifact' = live
  /\ phase' = "published"
  /\ UNCHANGED <<live, supported, supplied, override, defaultPrivacy, prior, restored>>

Refuse ==
  /\ phase = "running" /\ ~supported
  /\ phase' = "refused"
  /\ UNCHANGED <<live, supported, supplied, override, defaultPrivacy, prior, artifact, restored>>

FromArtifact(field) == IF field \in supplied THEN artifact[field] ELSE IF field = "privacy" THEN defaultPrivacy ELSE FALSE
Restore ==
  /\ phase = "published"
  /\ restored' = [field \in Fields |->
       IF field = "privacy" /\ override # "unspecified" /\ ~IgnorePrivacyOverride
       THEN override = "enabled"
       ELSE FromArtifact(field)]
  /\ phase' = "ready"
  /\ UNCHANGED <<live, supported, supplied, override, defaultPrivacy, prior, artifact>>

Progress == Publish \/ Refuse \/ Restore
Next == Progress \/ ((phase = "ready" \/ phase = "refused") /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Progress)
PublishedStateMatches == phase \in {"published", "ready"} => supported /\ artifact = live
UnsupportedPreserved == ~supported => artifact = prior /\ phase \in {"running", "refused"}
ExplicitPrivacyWins == phase = "ready" /\ override # "unspecified" => restored["privacy"] = (override = "enabled")
OtherFieldsRestored == phase = "ready" =>
    \A field \in Fields : field # "privacy" \/ override = "unspecified" => restored[field] = FromArtifact(field)
Finished == <> (phase \in {"ready", "refused"})
=============================================================================
