---- MODULE StorageParity ----
EXTENDS Naturals
CONSTANTS KeepGCS, DropV0
VARIABLES api, received, retained, stage, active, reply
vars == <<api, received, retained, stage, active, reply>>
Block == 262144
Init == /\ api \in {"json", "v0"}
        /\ received = 0 /\ retained = 0
        /\ stage = "start" /\ active = TRUE /\ reply = 0

Append == /\ stage = "start"
          /\ received' = received + Block /\ retained' = retained + Block
          /\ stage' = "uploaded" /\ reply' = IF api = "json" THEN 308 ELSE 200
          /\ UNCHANGED <<api, active>>

Reject == /\ stage = "uploaded"
          /\ active' = IF api = "json" THEN KeepGCS ELSE ~DropV0
          /\ received' = IF active' THEN received ELSE 0
          /\ retained' = IF active' THEN retained ELSE 0
          /\ stage' = "rejected" /\ reply' = 400 /\ UNCHANGED api

Observe == /\ stage \in {"rejected", "query", "v0query", "retry"}
           /\ stage' \in {"query", "v0query", "retry", "finalize", "delete"}
           /\ reply' = CASE ~active -> 400
                            [] stage' = "delete" -> 499
                            [] stage' = "query" -> 308
                            [] OTHER -> 200
           /\ active' = (active /\ stage' \notin {"delete", "finalize"})
           /\ received' = IF active /\ stage' = "finalize" THEN received + 1 ELSE received
           /\ retained' = IF active' THEN retained ELSE 0
           /\ UNCHANGED api

Partial == /\ stage = "start"
           /\ received' = ((Block + 1) \div Block) * Block
           /\ retained' = received'
           /\ reply' = IF api = "json" THEN 308 ELSE 400
           /\ stage' = "partial" /\ UNCHANGED <<api, active>>

Probe == /\ stage = "partial"
         /\ reply' = IF api = "json" THEN 308 ELSE 200
         /\ stage' = "probed" /\ UNCHANGED <<api, active, received, retained>>

Resume == /\ stage = "probed"
          /\ received' = received + Block /\ retained' = retained + Block
          /\ stage' = "resumed" /\ reply' = IF api = "json" THEN 308 ELSE 200
          /\ UNCHANGED <<api, active>>

Next == Partial \/ Probe \/ Resume \/ Append \/ Reject \/ Observe \/ (stage \in {"delete", "finalize", "resumed"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Correct == /\ retained = (IF active THEN received ELSE 0)
           /\ (stage = "uploaded" => received = Block)
           /\ (stage \in {"partial", "probed", "resumed"} =>
                /\ active /\ received = (IF stage = "resumed" THEN 2 * Block ELSE Block)
                /\ reply = (IF api = "json" THEN 308 ELSE IF stage = "partial" THEN 400 ELSE 200))
           /\ (stage \notin {"start", "uploaded", "partial", "probed", "resumed"} =>
                IF api = "json"
                THEN ~active /\ received = 0 /\ retained = 0 /\ reply = 400
                ELSE /\ received = (IF stage = "finalize" THEN Block + 1 ELSE Block)
                     /\ active = (stage \notin {"delete", "finalize"})
                     /\ reply = CASE stage = "rejected" -> 400
                                      [] stage = "query" -> 308
                                      [] stage = "delete" -> 499
                                      [] OTHER -> 200)
====
