---- MODULE PubsubScopeClone ----
EXTENDS Integers

CONSTANTS AliasClone, RetainOnFailure

Missing == "missing"
Empty == "empty"
Leased == "leased"
Acked == "acked"
Available == "available"

HasRecord(log) == IF log \in {Leased, Acked, Available} THEN 1 ELSE 0

VARIABLES phase, source, copy, baseline, refs, sourceChanged, copyChanged
vars == <<phase, source, copy, baseline, refs, sourceChanged, copyChanged>>

Init ==
  /\ phase = "idle"
  /\ source \in {Empty, Leased}
  /\ copy = Missing
  /\ baseline = source
  /\ refs = HasRecord(source)
  /\ sourceChanged = FALSE
  /\ copyChanged = FALSE

Prepare(from, to) ==
  /\ phase = from
  /\ phase' = to
  /\ UNCHANGED <<source, copy, baseline, refs, sourceChanged, copyChanged>>

Fail ==
  /\ phase \in {"idle", "state", "log"}
  /\ phase' = "idle"
  /\ refs' = IF RetainOnFailure /\ phase = "log" THEN refs + HasRecord(source) ELSE refs
  /\ UNCHANGED <<source, copy, baseline, sourceChanged, copyChanged>>

Commit ==
  /\ phase \in {"state", "index"}
  /\ phase = "state" => source = Empty
  /\ phase' = "published"
  /\ copy' = source
  /\ refs' = refs + HasRecord(source)
  /\ UNCHANGED <<source, baseline, sourceChanged, copyChanged>>

ChangeSource(value) ==
  /\ phase = "published"
  /\ source = Leased
  /\ source' = value
  /\ sourceChanged' = TRUE
  /\ UNCHANGED <<phase, copy, baseline, refs, copyChanged>>

ChangeCopy(value) ==
  /\ phase = "published"
  /\ copy = Leased
  /\ copy' = value
  /\ copyChanged' = TRUE
  /\ source' = IF AliasClone /\ source # Missing THEN value ELSE source
  /\ UNCHANGED <<phase, baseline, refs, sourceChanged>>

DropSource ==
  /\ phase = "published"
  /\ source # Missing
  /\ source' = Missing
  /\ sourceChanged' = TRUE
  /\ refs' = refs - HasRecord(source)
  /\ UNCHANGED <<phase, copy, baseline, copyChanged>>

DropCopy ==
  /\ phase = "published"
  /\ copy # Missing
  /\ copy' = Missing
  /\ copyChanged' = TRUE
  /\ refs' = refs - HasRecord(copy)
  /\ UNCHANGED <<phase, source, baseline, sourceChanged>>

Done ==
  /\ source = Missing
  /\ copy = Missing
  /\ UNCHANGED vars

Next ==
  \/ Prepare("idle", "state")
  \/ (source = Leased /\ Prepare("state", "log"))
  \/ Prepare("log", "index")
  \/ Fail
  \/ Commit
  \/ (\E value \in {Acked, Available}: ChangeSource(value) \/ ChangeCopy(value))
  \/ DropSource
  \/ DropCopy
  \/ Done

Spec == Init /\ [][Next]_vars

Ownership == refs = HasRecord(source) + HasRecord(copy)
PrivatePrepare == phase # "published" => source = baseline /\ copy = Missing
Independent ==
  /\ ~sourceChanged => source = baseline
  /\ (phase = "published" /\ ~copyChanged) => copy = baseline
====
