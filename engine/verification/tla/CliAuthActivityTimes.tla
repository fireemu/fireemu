--------------------------- MODULE CliAuthActivityTimes ---------------------------
CONSTANT BypassRefreshValidation
States == {"missing", "valid", "invalid"}
VARIABLES login, refresh, loaded, output, phase
vars == <<login, refresh, loaded, output, phase>>
Input == <<login, refresh>>
Empty == <<"empty", "empty">>
Previous == <<"previous", "previous">>
Valid == login # "invalid" /\ refresh # "invalid"

Init ==
  /\ login \in States /\ refresh \in States
  /\ loaded = Empty /\ output = Previous /\ phase = "input"

Load ==
  /\ phase = "input"
  /\ IF login # "invalid" /\ (refresh # "invalid" \/ BypassRefreshValidation)
        THEN /\ loaded' = Input
             /\ phase' = "loaded"
        ELSE /\ UNCHANGED loaded
             /\ phase' = "refused"
  /\ UNCHANGED <<login, refresh, output>>

Publish ==
  /\ phase = "loaded"
  /\ output' = loaded /\ phase' = "published"
  /\ UNCHANGED <<login, refresh, loaded>>

Next == Load \/ Publish \/ (phase \in {"published", "refused"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Load \/ Publish)
InvalidTimesAreAtomic == ~Valid => loaded = Empty /\ output = Previous
PublishedTimesMatch == phase = "published" => output = Input
Finished == <> (phase \in {"published", "refused"})
=============================================================================
