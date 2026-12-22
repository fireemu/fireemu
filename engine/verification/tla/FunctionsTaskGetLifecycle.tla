---- MODULE FunctionsTaskGetLifecycle ----
EXTENDS Naturals, Sequences
CONSTANT PreserveLatest
VARIABLES phase, dispatches, responses, lastResponse, history, latest
vars == <<phase, dispatches, responses, lastResponse, history, latest>>
Init == /\ phase = "Pending" /\ dispatches = 0 /\ responses = 0
        /\ lastResponse = FALSE /\ history = <<>> /\ latest = 0
Dispatch == /\ phase \in {"Pending", "Waiting"}
            /\ phase' = "Running" /\ dispatches' = dispatches + 1
            /\ lastResponse' = FALSE /\ UNCHANGED <<responses, history, latest>>
Retry == /\ phase = "Running" /\ dispatches = 1
         /\ phase' = "Waiting" /\ lastResponse' \in BOOLEAN
         /\ responses' = IF lastResponse' THEN 1 ELSE 0
         /\ UNCHANGED <<dispatches, history, latest>>
Finish == /\ phase = "Running" /\ dispatches = 2
          /\ phase' = "Gone" /\ history' = Append(history, 1) /\ latest' = 1
          /\ UNCHANGED <<dispatches, responses, lastResponse>>
Recreate == /\ phase = "Gone" /\ latest = 1 /\ Len(history) = 1
            /\ phase' = "Recreated" /\ UNCHANGED <<dispatches, responses, lastResponse, history, latest>>
Delete == /\ phase = "Recreated" /\ phase' = "Gone"
          /\ history' = Append(history, 2) /\ latest' = 2
          /\ UNCHANGED <<dispatches, responses, lastResponse>>
Expire == /\ Len(history) > 0 /\ phase = "Gone"
          /\ history' = Tail(history)
          /\ latest' = IF PreserveLatest /\ latest # Head(history) THEN latest ELSE 0
          /\ UNCHANGED <<phase, dispatches, responses, lastResponse>>
Done == /\ phase = "Gone" /\ Len(history) = 0 /\ UNCHANGED vars
Next == Dispatch \/ Retry \/ Finish \/ Recreate \/ Delete \/ Expire \/ Done
Spec == Init /\ [][Next]_vars
ResponseMatchesAttempt == /\ responses <= dispatches
                          /\ (phase = "Running" => ~lastResponse)
                          /\ (phase = "Waiting" => responses = (IF lastResponse THEN 1 ELSE 0))
LatestMatchesHistory == latest = IF Len(history) = 0 THEN 0 ELSE history[Len(history)]
====
