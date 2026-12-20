--------------------------- MODULE AuthSessionRetention ---------------------------
EXTENDS Naturals, FiniteSets
CONSTANT EvictLive
VARIABLES initial, expired, signins, pending, staged, kept, phase, sequence
vars == <<initial, expired, signins, pending, staged, kept, phase, sequence>>

\* IDs follow the total order on (creation instant, session id). The newest session occupies one reserved slot.
Capacity == 4
Ids == 1..Capacity
Init == /\ initial \in SUBSET Ids
        /\ expired \in SUBSET initial
        /\ signins \in 0..Capacity
        /\ signins + Cardinality(initial) <= Capacity
        /\ pending \in 0..1
        /\ staged = initial /\ kept = initial /\ phase = "ready" /\ sequence = 0

Full == signins + Cardinality(initial \ expired) + pending >= Capacity
Prepare == /\ phase = "ready"
           /\ phase' = IF Full THEN "refused" ELSE "staging"
           /\ UNCHANGED <<initial, expired, signins, pending, staged, kept, sequence>>

Oldest(s) == CHOOSE x \in s : \A y \in s : x <= y
Candidates == IF EvictLive \/ staged \cap expired = {} THEN staged ELSE staged \cap expired
Over == signins + pending + Cardinality(staged) + 1 > Capacity
Trim == /\ phase = "staging" /\ Over
        /\ staged' = staged \ {Oldest(Candidates)}
        /\ UNCHANGED <<initial, expired, signins, pending, kept, phase, sequence>>

Finish(ok) == /\ phase = "staging" /\ ~Over
              /\ phase' = IF ok THEN "published" ELSE "failed"
              /\ kept' = IF ok THEN staged ELSE kept
              /\ sequence' = IF ok THEN sequence + 1 ELSE sequence
              /\ UNCHANGED <<initial, expired, signins, pending, staged>>

Done == /\ phase \in {"refused", "published", "failed"}
        /\ UNCHANGED vars
Next == Prepare \/ Trim \/ (\E ok \in BOOLEAN : Finish(ok)) \/ Done
Spec == Init /\ [][Next]_vars
Atomic == IF phase = "published" THEN kept = staged /\ sequence = 1 ELSE kept = initial /\ sequence = 0
Budget == phase = "published" => signins + pending + Cardinality(kept) + 1 <= Capacity
ExpiryFirst == /\ initial \ staged \subseteq expired
               /\ \A removed \in initial \ staged : \A saved \in staged \cap expired : removed < saved
=============================================================================
