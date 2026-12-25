---- MODULE FunctionsCodebases ----
EXTENDS Naturals
VARIABLES gen, active, staged, Bases
CONSTANTS SingleWatch, CandidateStopsActive
Managed == SingleWatch \/ Bases = {"api", "jobs"}
Watching == Managed
vars == <<gen, active, staged, Bases>>
Init == /\ Bases \in {{"api"}, {"api", "jobs"}}
        /\ gen = [b \in Bases |-> 0]
        /\ active = gen
        /\ staged = [b \in Bases |-> "idle"]
Stage(b) == /\ Managed /\ staged[b] = "idle" /\ gen[b] < 2
            /\ staged' \in {[staged EXCEPT ![b] = s] : s \in {"compatible", "invalid"}}
            /\ UNCHANGED <<gen, active, Bases>>
Publish(b) == /\ UNCHANGED Bases /\ staged[b] # "idle"
              /\ staged' = [staged EXCEPT ![b] = "idle"]
              /\ IF staged[b] = "compatible"
                 THEN /\ gen' = [gen EXCEPT ![b] = @ + 1]
                      /\ active' = [active EXCEPT ![b] = gen[b]+1]
                 ELSE /\ UNCHANGED gen
                      /\ active' = IF CandidateStopsActive /\ Bases = {"api"} THEN [active EXCEPT ![b] = 3] ELSE active
Next == (\E b \in Bases : Stage(b) \/ Publish(b)) \/ ((\A b \in Bases : gen[b] = 2) /\ UNCHANGED vars)
Consistent == gen = active
Independent == [][\A b \in Bases : gen'[b] # gen[b] => staged[b] = "compatible" /\ (\A c \in Bases \ {b} : active'[c] = active[c])]_vars
====
