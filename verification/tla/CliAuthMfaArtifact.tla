---------------------------- MODULE CliAuthMfaArtifact ----------------------------
EXTENDS FiniteSets
CONSTANT Fault
Factors == {"phone", "totp"}
VARIABLES fixture, valid, stored, published, disclosed, phase
vars == <<fixture, valid, stored, published, disclosed, phase>>

Init ==
  /\ fixture \in SUBSET Factors
  /\ valid \in BOOLEAN
  /\ stored = {} /\ published = {} /\ disclosed = FALSE /\ phase = "input"

Load ==
  /\ phase = "input"
  /\ phase' = IF valid THEN "loaded" ELSE "refused"
  /\ stored' = IF valid \/ Fault = "partial" THEN fixture ELSE {}
  /\ UNCHANGED <<fixture, valid, published, disclosed>>

Lookup ==
  /\ phase = "loaded"
  /\ disclosed' = (Fault = "private-view" /\ "totp" \in stored)
  /\ phase' = "queried"
  /\ UNCHANGED <<fixture, valid, stored, published>>

Publish ==
  /\ phase = "queried"
  /\ published' = stored
  /\ phase' = "published"
  /\ UNCHANGED <<fixture, valid, stored, disclosed>>

Next ==
  Load \/ Lookup \/ Publish \/ (phase \in {"published", "refused"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Load \/ Lookup \/ Publish)
RefusalKeepsState == phase = "refused" => stored = {} /\ published = {}
PublicViewOmitsSecret == ~disclosed
ExportKeepsFactors == phase = "published" => published = fixture
Finished == <> (phase \in {"published", "refused"})
=============================================================================
