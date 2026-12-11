------------------------ MODULE SuiteRunnerCompletion ------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES actual, finished, recorded, lost, collected, verdict
vars == <<actual, finished, recorded, lost, collected, verdict>>
Groups == {"quick", "slow"}
ExitCodes == {0, 7, 127}
Missing == 256


Init ==
  /\ actual \in [Groups -> ExitCodes]
  /\ finished = {}
  /\ recorded = [g \in Groups |-> Missing]
  /\ lost = FALSE
  /\ collected = FALSE
  /\ verdict = [g \in Groups |-> "pending"]

Finish(g, write) ==
  /\ g \notin finished
  /\ finished' = finished \cup {g}
  /\ recorded' = [recorded EXCEPT ![g] = IF write THEN actual[g] ELSE Missing]
  /\ UNCHANGED <<actual, lost, collected, verdict>>

Forget ==
  /\ ~lost
  /\ lost' = TRUE
  /\ UNCHANGED <<actual, finished, recorded, collected, verdict>>

Result(g) ==
  CASE Fault = "lost_wait" /\ lost -> "fail"
    [] Fault = "ignore_127" /\ recorded[g] = 127 -> "pass"
    [] Fault = "ignore_missing" /\ recorded[g] = Missing -> "pass"
    [] recorded[g] = 0 -> "pass"
    [] OTHER -> "fail"

Collect ==
  /\ finished = Groups
  /\ ~collected
  /\ collected' = TRUE
  /\ verdict' = [g \in Groups |-> Result(g)]
  /\ UNCHANGED <<actual, finished, recorded, lost>>

Next ==
  (\E g \in Groups, write \in BOOLEAN : Finish(g, write)) \/ Forget \/ Collect
  \/ (collected /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

SuccessPreserved == collected => \A g \in Groups : recorded[g] = 0 => verdict[g] = "pass"
FailurePreserved == collected => \A g \in Groups : actual[g] # 0 => verdict[g] = "fail"
MissingRejected == collected => \A g \in Groups : recorded[g] = Missing => verdict[g] = "fail"

=============================================================================
