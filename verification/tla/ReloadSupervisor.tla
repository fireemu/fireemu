----------------------- MODULE ReloadSupervisor -----------------------
EXTENDS Naturals
VARIABLES previous, delay, warned, published
vars == <<previous, delay, warned, published>>
Failures == {"missing", "syntaxA", "syntaxB"}
Init == /\ previous = "startup" /\ delay = 750 /\ warned = FALSE /\ published = 0
Next == \E result \in Failures \cup {"unchanged", "changed"} :
        /\ previous' = result
        /\ warned' = (result \in Failures /\ result # previous)
        /\ delay' = IF result \notin Failures \/ previous \notin Failures THEN 750
                     ELSE IF delay * 2 > 8000 THEN 8000 ELSE delay * 2
        /\ published' = IF result = "changed" THEN 1 - published ELSE published
Spec == Init /\ [][Next]_vars
Bounded == delay \in {750, 1500, 3000, 6000, 8000}
Recovered == previous \notin Failures => delay = 750 /\ ~warned
KeepGood == [] [(previous' # "changed" => published' = published)]_vars
NoDuplicates == [] [(previous' = previous => ~warned')]_vars
NewReason == [] [(previous' \in Failures /\ previous' # previous => warned')]_vars
=======================================================================
