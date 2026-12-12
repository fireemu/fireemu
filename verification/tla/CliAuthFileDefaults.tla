----------------------- MODULE CliAuthFileDefaults -----------------------
EXTENDS Integers
CONSTANT Fault
VARIABLES start, created, since, member, phase, published
vars == <<start, created, since, member, phase, published>>
Prior == <<"previous">>
Init == /\ start \in {-2, 1700003000}
        /\ created \in {"absent", "early", "later", "invalid"}
        /\ since \in {"absent", "explicit", "invalid"}
        /\ member \in {"absent", "value", "null"}
        /\ phase = "input" /\ published = Prior
Valid == member # "null" /\ created # "invalid" /\ since # "invalid"
Origin == CASE created = "early" -> -1001 [] created = "later" -> 1234 [] OTHER -> 0
Seconds == IF Origin < 0 THEN -((-Origin) \div 1000) ELSE Origin \div 1000
ExpectedSeconds == CASE since = "explicit" -> 5 [] created = "early" -> -1 [] created = "later" -> 1 [] OTHER -> 0
Expected == <<Origin, ExpectedSeconds, Origin, start>>
Restore == /\ phase = "input"
           /\ phase' = IF Valid \/ Fault = "early" THEN "loaded" ELSE "refused"
           /\ UNCHANGED <<start, created, since, member, published>>
Publish == /\ phase = "loaded"
           /\ phase' = "published"
           /\ published' = IF ~Valid THEN <<"invalid">>
                             ELSE IF Fault = "floor" /\ since = "absent"
                                  THEN <<Origin, Origin \div 1000, Origin, start>>
                                  ELSE <<Origin, IF since = "absent" THEN Seconds ELSE 5, Origin,
                                          IF Fault = "clock" THEN ExpectedSeconds ELSE start>>
           /\ UNCHANGED <<start, created, since, member>>
Next == Restore \/ Publish \/ (phase \in {"refused", "published"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Restore \/ Publish)
Preserved == ~Valid => published = Prior
Defaults == (Valid /\ phase = "published") => published = Expected
Complete == <> (phase \in {"published", "refused"})
==========================================================================
