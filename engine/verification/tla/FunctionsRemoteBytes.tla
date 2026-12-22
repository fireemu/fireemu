---- MODULE FunctionsRemoteBytes ----
EXTENDS Naturals
CONSTANT ForgetMetadata
VARIABLES used, count
Init == /\ used = 0 /\ count = 0
Publish == /\ used + 3 <= 6 /\ used' = used + 3 /\ count' = count + 1
Retire == /\ count > 0 /\ used' = used - (IF ForgetMetadata THEN 2 ELSE 3) /\ count' = count - 1
Next == Publish \/ Retire
Charged == used = 3 * count /\ used <= 6
====
