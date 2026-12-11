------------------------ MODULE TlaCachePublication ------------------------
CONSTANT PartialPublication

Writers == {"first", "second", "independent"}
Keys == {"shared", "changed"}
Missing == [writer |-> "none", verdict |-> "none"]
Key(writer) == IF writer = "independent" THEN "changed" ELSE "shared"
VARIABLES status, visible, observed
vars == <<status, visible, observed>>

Init ==
  /\ status = [writer \in Writers |-> "running"]
  /\ visible = [key \in Keys |-> Missing]
  /\ observed = [key \in Keys |-> Missing]

Finish(writer, verdict) ==
  /\ status[writer] = "running"
  /\ status' = [status EXCEPT ![writer] = verdict]
  /\ visible' = IF PartialPublication
                THEN [visible EXCEPT ![Key(writer)] = [writer |-> writer, verdict |-> verdict]]
                ELSE visible
  /\ UNCHANGED observed

Publish(writer) ==
  /\ status[writer] = "passed"
  /\ status' = [status EXCEPT ![writer] = "published"]
  /\ visible' = [visible EXCEPT ![Key(writer)] = [writer |-> writer, verdict |-> "passed"]]
  /\ UNCHANGED observed

Read(key) ==
  /\ observed' = [observed EXCEPT ![key] = visible[key]]
  /\ UNCHANGED <<status, visible>>

Next ==
  \/ \E writer \in Writers :
      Publish(writer) \/ (\E verdict \in {"passed", "failed", "interrupted"} : Finish(writer, verdict))
  \/ \E key \in Keys : Read(key)

Spec == Init /\ [][Next]_vars

VerifiedReceiptsOnly ==
  \A key \in Keys :
    observed[key] # Missing =>
      /\ observed[key].verdict = "passed"
      /\ Key(observed[key].writer) = key
      /\ status[observed[key].writer] = "published"
=============================================================================
