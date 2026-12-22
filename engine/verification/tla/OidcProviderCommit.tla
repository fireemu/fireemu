--------------------------- MODULE OidcProviderCommit ---------------------------
EXTENDS Naturals

CONSTANT BypassRecheck

VARIABLES live, verified, phase, publication, observed
vars == <<live, verified, phase, publication, observed>>

Config == [issuer: 0..1, client: 0..1, epoch: 0..1, enabled: BOOLEAN]
Ready == [issuer |-> 0, client |-> 0, epoch |-> 0, enabled |-> TRUE]

Init ==
  /\ live = Ready
  /\ verified = Ready
  /\ phase = "idle"
  /\ publication = FALSE
  /\ observed = FALSE

Verify ==
  /\ phase = "idle"
  /\ live.enabled
  /\ verified' = live
  /\ phase' = "hook"
  /\ UNCHANGED <<live, publication, observed>>

Configure(config) ==
  /\ phase = "hook"
  /\ live' = config
  /\ UNCHANGED <<verified, phase, publication, observed>>

Commit(readable) ==
  /\ phase = "hook"
  /\ publication' = (BypassRecheck \/ (readable /\ live = verified))
  /\ observed' = readable
  /\ phase' = "done"
  /\ UNCHANGED <<live, verified>>

Next ==
  \/ Verify
  \/ \E config \in Config : Configure(config)
  \/ \E readable \in BOOLEAN : Commit(readable)
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ live \in Config
  /\ verified \in Config
  /\ phase \in {"idle", "hook", "done"}
  /\ publication \in BOOLEAN
  /\ observed \in BOOLEAN

PublishedWithCurrentTrust ==
  publication => (phase = "done" /\ observed /\ live = verified /\ live.enabled)
==============================================================================
