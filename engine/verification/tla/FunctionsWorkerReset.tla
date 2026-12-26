---- MODULE FunctionsWorkerReset ----
CONSTANTS Fence, ClearOnError
VARIABLES live, swapped, pending, dirty, replied, cleared, failed
vars == <<live, swapped, pending, dirty, replied, cleared, failed>>
Init == live = TRUE /\ swapped = FALSE /\ pending = FALSE /\ dirty = FALSE /\ replied = FALSE /\ cleared = FALSE /\ failed = FALSE
WorkerWrite == live /\ ~pending /\ pending' = TRUE
               /\ UNCHANGED <<live, swapped, dirty, replied, cleared, failed>>
SwapState == ~swapped /\ swapped' = TRUE /\ dirty' = FALSE
             /\ UNCHANGED <<live, pending, replied, cleared, failed>>
StopWorkers == swapped /\ live /\ live' = FALSE
               /\ failed' \in BOOLEAN
               /\ cleared' = (~failed' \/ ClearOnError)
               /\ pending' = (pending /\ (~Fence \/ failed'))
               /\ UNCHANGED <<swapped, dirty, replied>>
\* The single-threaded server resumes its data ports when it waits for the new hello.
Dispatch == ~failed /\ pending /\ (~swapped \/ ~live) /\ pending' = FALSE /\ dirty' = TRUE
            /\ UNCHANGED <<live, swapped, replied, cleared, failed>>
Reply == ~live /\ ~replied /\ replied' = TRUE /\ UNCHANGED <<live, swapped, pending, dirty, cleared, failed>>
Next == WorkerWrite \/ SwapState \/ StopWorkers \/ Dispatch \/ Reply \/ (replied /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Clean == replied => (~dirty /\ cleared)
====
