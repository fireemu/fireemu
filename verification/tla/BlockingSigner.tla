---- MODULE BlockingSigner ----
VARIABLES wanted, phase, key, banner, worker, signed
vars == <<wanted, phase, key, banner, worker, signed>>
Init == /\ wanted \in BOOLEAN
        /\ phase = "start"
        /\ key = 0 /\ banner = 0 /\ worker = 0 /\ signed = 0
Start == /\ phase = "start"
         /\ key' \in (IF wanted THEN {1, 2} ELSE {0})
         /\ phase' = "ready"
         /\ UNCHANGED <<wanted, banner, worker, signed>>
Publish == /\ phase = "ready"
           /\ banner' \in {0, key}
           /\ worker' \in {0, key}
           /\ phase' = "running"
           /\ UNCHANGED <<wanted, key, signed>>
Sign == /\ phase = "running" /\ wanted
        /\ signed' = key
        /\ UNCHANGED <<wanted, phase, key, banner, worker>>
Stop == /\ phase \in {"start", "ready", "running"}
        /\ phase' = "closed" /\ key' = 0 /\ worker' = 0
        /\ UNCHANGED <<wanted, banner, signed>>
Next == Start \/ Publish \/ Sign \/ Stop \/ (phase = "closed" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Ownership == (key # 0) <=> (wanted /\ phase \in {"ready", "running"})
Consistency == /\ worker \in {0, key}
               /\ (phase = "running" => (banner \in {0, key} /\ signed \in {0, key}))
               /\ (signed # 0 => (wanted /\ banner \in {0, signed}))
====
