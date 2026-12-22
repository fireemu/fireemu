---- MODULE AuthSessionConfig ----
EXTENDS Naturals
CONSTANT StableSeed
VARIABLES defaultFlag, sessionFlag, copy, named
vars == <<defaultFlag, sessionFlag, copy, named>>
Init == /\ defaultFlag = FALSE /\ sessionFlag = FALSE /\ copy = FALSE /\ named = FALSE
Register == /\ ~named /\ named' = TRUE
            /\ sessionFlag' = defaultFlag /\ copy' = defaultFlag /\ UNCHANGED defaultFlag
PatchDefault == /\ defaultFlag' = ~defaultFlag /\ UNCHANGED <<named, copy>>
                /\ sessionFlag' = IF named /\ ~StableSeed THEN defaultFlag' ELSE sessionFlag
PatchNamed == /\ named /\ sessionFlag' = ~sessionFlag /\ copy' = ~copy /\ UNCHANGED <<defaultFlag, named>>
RefuseRegistration == /\ ~named /\ UNCHANGED vars
Next == Register \/ PatchDefault \/ PatchNamed \/ RefuseRegistration
Spec == Init /\ [][Next]_vars
NamedConfigurationIsIndependent == named => sessionFlag = copy
====
