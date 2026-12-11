-------------------------- MODULE CliAuthEffectiveSettings --------------------------
EXTENDS TLC

CONSTANT Fault
Flags == {"privacy", "duplicate", "signup", "deletion"}
Empty == [key \in Flags |-> FALSE]
VARIABLES imported, overridden, values, default, named, seeded, namedAtCreate,
          resetBefore, resetAfter, phase
vars == <<imported, overridden, values, default, named, seeded, namedAtCreate,
          resetBefore, resetAfter, phase>>

Init ==
  /\ imported \in [Flags -> BOOLEAN]
  /\ overridden \in SUBSET Flags
  /\ values \in [Flags -> BOOLEAN]
  /\ default = Empty /\ named = Empty /\ seeded = FALSE /\ namedAtCreate = Empty
  /\ resetBefore = Empty /\ resetAfter = Empty /\ phase = "start"

Effective == [key \in Flags |-> IF key \in overridden THEN values[key] ELSE imported[key]]
Start ==
  /\ phase = "start"
  /\ phase' = "started" /\ default' = Effective
  /\ UNCHANGED <<imported, overridden, values, named, seeded, namedAtCreate, resetBefore, resetAfter>>

Create ==
  /\ phase = "started" /\ ~seeded
  /\ phase' = "created" /\ seeded' = TRUE /\ namedAtCreate' = default
  /\ named' = IF Fault = "drop-named" THEN Empty ELSE default
  /\ UNCHANGED <<imported, overridden, values, default, resetBefore, resetAfter>>

Edit ==
  /\ phase = "created"
  /\ phase' = "edited" /\ default' \in [Flags -> BOOLEAN]
  /\ UNCHANGED <<imported, overridden, values, named, seeded, namedAtCreate, resetBefore, resetAfter>>

Reset ==
  /\ phase = "edited"
  /\ phase' = "reset" /\ resetBefore' = default
  /\ default' = IF Fault = "drop-reset" THEN Empty ELSE default
  /\ resetAfter' = default'
  /\ UNCHANGED <<imported, overridden, values, named, seeded, namedAtCreate>>

Next == Start \/ Create \/ Edit \/ Reset \/ (phase = "reset" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Start \/ Create \/ Edit \/ Reset)
StartupOverrides == phase = "started" => default = Effective
NamedKeepsInitialValues == seeded => named = namedAtCreate
ResetKeepsLiveConfig == phase = "reset" => resetAfter = resetBefore
Finished == <> (phase = "reset")
=============================================================================
