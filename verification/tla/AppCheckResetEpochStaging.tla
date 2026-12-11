-------------------------- MODULE AppCheckResetEpochStaging --------------------------
EXTENDS Naturals, Sequences

CONSTANT Fault
Projects == {"default", "unassigned", "named"}
Scope == <<"default", "unassigned">>
RangeOfScope == {Scope[i] : i \in DOMAIN Scope}
VARIABLES failAt, staged, phase, epochs, ring, stores
vars == <<failAt, staged, phase, epochs, ring, stores>>

Init ==
  /\ failAt \in 0..Len(Scope)
  /\ staged = 0
  /\ phase = "drawing"
  /\ epochs = [p \in Projects |-> 1]
  /\ ring = [p \in Projects |-> 1]
  /\ stores = "live"

Draw ==
  /\ phase = "drawing"
  /\ staged < Len(Scope)
  /\ IF failAt = staged + 1 /\ Fault # "fallback"
     THEN /\ phase' = "refused"
          /\ staged' = staged
          /\ epochs' = epochs
     ELSE /\ phase' = "drawing"
          /\ staged' = staged + 1
          /\ epochs' = IF Fault = "early" THEN [epochs EXCEPT ![Scope[staged + 1]] = 2] ELSE epochs
  /\ UNCHANGED <<failAt, ring, stores>>

Publish ==
  /\ phase = "drawing"
  /\ staged = Len(Scope)
  /\ phase' = "published"
  /\ epochs' = [p \in Projects |-> IF p \in RangeOfScope THEN 2 ELSE epochs[p]]
  /\ ring' = [p \in Projects |-> IF p \in RangeOfScope THEN 0 ELSE ring[p]]
  /\ stores' = "reset"
  /\ UNCHANGED <<failAt, staged>>

Done == phase \in {"refused", "published"} /\ UNCHANGED vars
Next == Draw \/ Publish \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Draw) /\ WF_vars(Publish)

NoPartialPublication ==
  IF phase = "published"
  THEN /\ stores = "reset"
       /\ \A p \in RangeOfScope : epochs[p] = 2 /\ ring[p] = 0
  ELSE /\ stores = "live"
       /\ \A p \in RangeOfScope : epochs[p] = 1 /\ ring[p] = 1

NoFallback == phase = "published" => failAt = 0
NamedUnaffected == epochs["named"] = 1 /\ ring["named"] = 1
Completes == <>(phase \in {"refused", "published"})
=============================================================================
