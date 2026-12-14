---- MODULE FunctionsCodebases ----
EXTENDS Naturals
VARIABLES gen, active, staged
Bases == {"api", "jobs"}
vars == <<gen, active, staged>>
Init == /\ gen = [b \in Bases |-> 0]
        /\ active = gen
        /\ staged = [b \in Bases |-> "idle"]
Stage(b) == /\ staged[b] = "idle" /\ gen[b] < 2
            /\ staged' \in {[staged EXCEPT ![b] = s] : s \in {"compatible", "invalid"}}
            /\ UNCHANGED <<gen, active>>
Publish(b) == /\ staged[b] # "idle"
              /\ staged' = [staged EXCEPT ![b] = "idle"]
              /\ IF staged[b] = "compatible"
                 THEN /\ gen' = [gen EXCEPT ![b] = @ + 1]
                      /\ active' = [active EXCEPT ![b] = gen[b]+1]
                 ELSE UNCHANGED <<gen, active>>
Next == (\E b \in Bases : Stage(b) \/ Publish(b)) \/ ((\A b \in Bases : gen[b] = 2) /\ UNCHANGED vars)
Consistent == gen = active
Independent == [][\A b \in Bases : gen'[b] # gen[b] => staged[b] = "compatible" /\ (\A c \in Bases \ {b} : active'[c] = active[c])]_vars
====
