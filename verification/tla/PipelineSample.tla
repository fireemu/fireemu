---- MODULE PipelineSample ----
EXTENDS Naturals, Sequences
VARIABLES requests, stage, draws, stages
vars == <<requests, stage, draws, stages>>
Init == requests = 0 /\ stage = 0 /\ draws = 0 /\ stages = <<>>
Sample == /\ stage < 3
          /\ stages' = Append(stages, <<IF Len(stages) = 0 THEN draws ELSE draws - 1, stage>>)
          /\ draws' = IF Len(stages) = 0 THEN draws + 1 ELSE draws
          /\ stage' = stage + 1 /\ UNCHANGED requests
Skip == /\ stage < 3 /\ stage' = stage + 1 /\ UNCHANGED <<draws, requests, stages>>
Finish == /\ stage = 3 /\ requests' = requests + 1 /\ stage' = 0 /\ stages' = <<>> /\ UNCHANGED draws
Next == IF requests < 4 THEN Sample \/ Skip \/ Finish ELSE UNCHANGED vars
SharedSeed == /\ draws <= requests + 1
              /\ (Len(stages) = 0 => draws <= requests)
              /\ \A i \in DOMAIN stages : stages[i][1] + 1 = draws /\ stages[i][2] < stage
              /\ \A i, j \in DOMAIN stages : i < j => stages[i][2] < stages[j][2]
====
