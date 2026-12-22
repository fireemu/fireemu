------------------------------ MODULE GrpcDiag ------------------------------
EXTENDS Naturals, Sequences
VARIABLES frames, unsupported, completed, outcome
vars == <<frames, unsupported, completed, outcome>>
Frame == {"ok", "badFlag", "compressed", "oversized", "partial", "headerOnly"}
Init == /\ frames \in UNION {[1..n -> Frame] : n \in 0..3}
        /\ unsupported \in BOOLEAN
        /\ completed = 0
        /\ outcome = "reading"
Finish(result) == /\ outcome' = result
                  /\ UNCHANGED completed
Step == /\ outcome = "reading"
        /\ UNCHANGED <<frames, unsupported>>
        /\ IF unsupported THEN Finish("encoding")
            ELSE IF completed = Len(frames) \/ frames[completed+1] = "headerOnly"
            THEN Finish(IF completed = 0 THEN "missing" ELSE "accepted")
            ELSE IF frames[completed+1] = "ok"
            THEN /\ completed' = completed + 1
                 /\ UNCHANGED outcome
            ELSE Finish(frames[completed+1])
Next == Step \/ (outcome # "reading" /\ UNCHANGED vars)
Prefix == /\ completed <= Len(frames)
          /\ \A i \in 1..completed : frames[i] = "ok"
          /\ (outcome = "accepted" => completed > 0 /\ ~unsupported)
          /\ (outcome = "missing" => completed = 0 /\ ~unsupported)
          /\ (unsupported => completed = 0 /\ outcome \in {"reading", "encoding"})
          /\ (outcome \in Frame => completed < Len(frames) /\ outcome = frames[completed+1])
=============================================================================
