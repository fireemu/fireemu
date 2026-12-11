--------------------------- MODULE CliAuthTenantSidecar ---------------------------
CONSTANT AlwaysStrict
Profiles == {"Emulator", "Strict", "Exact"}
VARIABLES profile, imported, effective, emitted, reloaded, phase
vars == <<profile, imported, effective, emitted, reloaded, phase>>

Enabled(mode, sidecar) == (mode = "Strict") \/ sidecar

Init ==
  /\ profile \in Profiles
  /\ imported \in BOOLEAN
  /\ effective = Enabled(profile, imported)
  /\ emitted = FALSE /\ reloaded = FALSE /\ phase = "running"

Publish ==
  /\ phase = "running"
  /\ phase' = "published"
  /\ emitted' = IF AlwaysStrict THEN profile # "Emulator" \/ imported ELSE effective
  /\ UNCHANGED <<profile, imported, effective, reloaded>>

Reload ==
  /\ phase = "published"
  /\ phase' = "reloaded"
  /\ reloaded' = Enabled(profile, emitted)
  /\ UNCHANGED <<profile, imported, effective, emitted>>

Next == Publish \/ Reload \/ (phase = "reloaded" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Publish \/ Reload)
SidecarMatchesEffective == phase # "running" => emitted = effective
SelfRoundTrip == phase = "reloaded" => reloaded = effective
Finished == <> (phase = "reloaded")
=============================================================================
