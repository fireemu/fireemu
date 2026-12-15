----------------------- MODULE ReloadSupervisor -----------------------
EXTENDS Naturals
VARIABLES previous, delay, warned, published, candidate, observed
vars == <<previous, delay, warned, published, candidate, observed>>
Failures == {"missing", "fifo", "syntaxA", "syntaxB"}
Versions == {"syntaxA", "syntaxB", "validA", "validB"}
Stamps == [version : Versions, modified : 0..1, length : 1..2]
Idle == [version |-> "none", modified |-> 0, length |-> 0]
Init == /\ previous = "startup" /\ delay = 750 /\ warned = FALSE
        /\ published = "validA" /\ candidate = Idle /\ observed = Idle

\* The first read happens after delay. A missing file can fail either read.
Scan == /\ candidate = Idle
        /\ candidate' \in Stamps /\ observed' = Idle
        /\ warned' = FALSE
        /\ UNCHANGED <<previous, delay, published>>
Finish(result) ==
        /\ candidate' = Idle
        /\ previous' = result
        /\ warned' = (result \in Failures /\ result # previous)
        /\ delay' = IF result \notin Failures \/ previous \notin Failures THEN 750
                     ELSE IF delay * 2 > 8000 THEN 8000 ELSE delay * 2
        /\ published' = IF result \in Failures THEN published ELSE result

\* A confirmation 250 ms later consumes the pending candidate, including on mismatch.
Confirm == /\ candidate # Idle
           /\ observed' \in Stamps
           /\ IF observed' = candidate THEN Finish(observed'.version)
              ELSE /\ candidate' = Idle
                   /\ warned' = FALSE
                   /\ UNCHANGED <<previous, delay, published>>
Next == Scan \/ Confirm \/ (\E error \in {"missing", "fifo"} : Finish(error) /\ observed' = Idle)
Spec == Init /\ [][Next]_vars
Bounded == delay \in {750, 1500, 3000, 6000, 8000}
Recovered == previous \notin Failures => delay = 750 /\ ~warned
KeepGood == [] [(published' # published => observed' = candidate /\ candidate # Idle /\ candidate' = Idle
                  /\ previous' \notin Failures /\ published' = candidate.version)]_vars
DiscardUnstable == [] [(candidate # Idle /\ observed' # Idle /\ observed' # candidate =>
                           UNCHANGED <<previous, delay, published>> /\ ~warned')]_vars
NoDuplicates == [] [(previous' = previous => ~warned')]_vars
NewReason == [] [(previous' \in Failures /\ previous' # previous => warned')]_vars
=======================================================================
