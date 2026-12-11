-------------------------- MODULE CbmcCacheSeedAttempts -------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES latest, active, outcome, manifest, usedCache, requiredCold
vars == <<latest, active, outcome, manifest, usedCache, requiredCold>>
Attempts == 1..3

Init ==
  /\ latest = 0
  /\ active = {}
  /\ outcome = [i \in Attempts |-> "not-started"]
  /\ manifest = 0
  /\ usedCache = [i \in Attempts |-> FALSE]
  /\ requiredCold = [i \in Attempts |-> FALSE]

Start ==
  /\ latest < 3
  /\ LET i == latest + 1
         needsCold == (latest # manifest) \/ (active # {})
     IN /\ latest' = i
        /\ active' = active \cup {i}
        /\ outcome' = [outcome EXCEPT ![i] = "running"]
        /\ requiredCold' = [requiredCold EXCEPT ![i] = needsCold]
        /\ usedCache' = [usedCache EXCEPT ![i] = ~needsCold \/ Fault = "reuse_after_failure"]
  /\ UNCHANGED manifest

Finish(i, result) ==
  /\ i \in active
  /\ active' = active \ {i}
  /\ outcome' = [outcome EXCEPT ![i] = result]
  /\ manifest' = IF result = "success" /\ active = {i} /\ (i = latest \/ Fault = "publish_superseded")
                  THEN latest ELSE manifest
  /\ UNCHANGED <<latest, usedCache, requiredCold>>

Next ==
  Start \/ (\E i \in Attempts, result \in {"success", "failure"} : Finish(i, result))
  \/ (latest = 3 /\ active = {} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

Ready == active = {} /\ manifest # 0 /\ (manifest = latest \/ Fault = "ignore_attempt")
LatestSuccess == Ready => outcome[latest] = "success"
FailedStateForcesFreshProof == \A i \in Attempts : requiredCold[i] => ~usedCache[i]

=============================================================================
