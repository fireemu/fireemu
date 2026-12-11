-------------------------- MODULE CbmcCacheSeedAttempts -------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES latest, active, outcome, manifest, usedCache, requiredCold, checked, imported, publishedAt
vars == <<latest, active, outcome, manifest, usedCache, requiredCold, checked, imported, publishedAt>>
Attempts == 1..3
Ready == active = {} /\ manifest # 0 /\ (manifest = latest \/ Fault = "ignore_attempt")

Init ==
  /\ latest = 0
  /\ active = {}
  /\ outcome = [i \in Attempts |-> "not-started"]
  /\ manifest = 0
  /\ checked = 0
  /\ imported = 0
  /\ publishedAt = 0
  /\ usedCache = [i \in Attempts |-> FALSE]
  /\ requiredCold = [i \in Attempts |-> FALSE]

Start ==
  /\ latest < 3
  /\ (checked = 0 \/ Fault = "allow_begin_during_import")
  /\ LET i == latest + 1
         needsCold == (latest # manifest) \/ (active # {})
     IN /\ latest' = i
        /\ active' = active \cup {i}
        /\ outcome' = [outcome EXCEPT ![i] = "running"]
        /\ requiredCold' = [requiredCold EXCEPT ![i] = needsCold]
        /\ usedCache' = [usedCache EXCEPT ![i] = ~needsCold \/ Fault = "reuse_after_failure"]
  /\ UNCHANGED <<manifest, checked, imported, publishedAt>>

Finish(i, result) ==
  /\ i \in active
  /\ active' = active \ {i}
  /\ outcome' = [outcome EXCEPT ![i] = result]
  /\ manifest' = IF result = "success" /\ active = {i} /\ (i = latest \/ Fault = "publish_superseded")
                  THEN latest ELSE manifest
  /\ UNCHANGED <<latest, usedCache, requiredCold, checked, imported, publishedAt>>

CheckImport ==
  /\ Ready
  /\ checked = 0
  /\ checked' = latest
  /\ UNCHANGED <<latest, active, outcome, manifest, usedCache, requiredCold, imported, publishedAt>>

PublishImport ==
  /\ checked # 0
  /\ imported' = checked
  /\ publishedAt' = latest
  /\ checked' = 0
  /\ UNCHANGED <<latest, active, outcome, manifest, usedCache, requiredCold>>

Next ==
  Start \/ (\E i \in Attempts, result \in {"success", "failure"} : Finish(i, result))
  \/ CheckImport \/ PublishImport
  \/ (latest = 3 /\ active = {} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

LatestSuccess == Ready => outcome[latest] = "success"
FailedStateForcesFreshProof == \A i \in Attempts : requiredCold[i] => ~usedCache[i]
ImportUsesCheckedAttempt == imported = publishedAt

=============================================================================
