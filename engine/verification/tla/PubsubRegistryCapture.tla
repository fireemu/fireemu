---- MODULE PubsubRegistryCapture ----
EXTENDS FiniteSets, Integers

CONSTANTS IncludeForeign, LeakOnFailure
Owners == {"owned", "foreign"}
VARIABLES phase, live, baseline, copy, refs, selected
vars == <<phase, live, baseline, copy, refs, selected>>

Init ==
  /\ phase = "idle"
  /\ live \in SUBSET Owners
  /\ baseline = live
  /\ selected \in SUBSET Owners
  /\ copy = {}
  /\ refs = Cardinality(live)

Prepare ==
  /\ phase = "idle"
  /\ phase' = "private"
  /\ UNCHANGED <<live, baseline, selected, copy, refs>>

Abort ==
  /\ phase = "private"
  /\ phase' = "idle"
  /\ refs' = IF LeakOnFailure THEN refs + Cardinality(live \cap selected) ELSE refs
  /\ UNCHANGED <<live, baseline, selected, copy>>

Commit ==
  /\ phase = "private"
  /\ phase' = "saved"
  /\ copy' = IF IncludeForeign THEN live ELSE live \cap selected
  /\ refs' = refs + Cardinality(copy')
  /\ UNCHANGED <<live, baseline, selected>>

ChangeLive(next) ==
  /\ phase \in {"saved", "dropped"}
  /\ live' = next
  /\ refs' = refs + Cardinality(next) - Cardinality(live)
  /\ UNCHANGED <<phase, baseline, selected, copy>>

Release ==
  /\ phase = "saved"
  /\ phase' = "dropped"
  /\ copy' = {}
  /\ refs' = refs - Cardinality(copy)
  /\ UNCHANGED <<live, baseline, selected>>

Next == Prepare \/ Abort \/ Commit \/ (\E next \in SUBSET Owners: ChangeLive(next)) \/ Release
Spec == Init /\ [][Next]_vars

Scoped == copy \subseteq selected
Frozen == phase = "saved" => copy = baseline \cap selected
Private == phase \in {"idle", "private"} => live = baseline /\ copy = {}
OwnsReferences == refs = Cardinality(live) + Cardinality(copy)
====
