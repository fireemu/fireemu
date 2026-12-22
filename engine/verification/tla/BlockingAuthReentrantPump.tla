---- MODULE BlockingAuthReentrantPump ----
EXTENDS Naturals
CONSTANTS MaxDepth, GlobalLimit, Resume, Cap
VARIABLES depth, owner, waiter, phase
vars == <<depth, owner, waiter, phase>>

\* The outer hook awaits a transaction. Another transaction initially owns its lock.
Init == /\ depth = 1 /\ owner = TRUE /\ waiter = "request" /\ phase = "pump"

Request == /\ waiter = "request"
           /\ waiter' = IF owner THEN "paused_tx_lock" ELSE "ready"
           /\ UNCHANGED <<depth, owner, phase>>

Release == /\ owner /\ owner' = FALSE
           /\ UNCHANGED <<depth, waiter, phase>>

ResumeDeferred == /\ Resume /\ ~owner /\ waiter = "paused_tx_lock"
                  /\ waiter' = "ready"
                  /\ UNCHANGED <<depth, owner, phase>>

\* A finite chain of synchronous requests ends on completion or capacity refusal.
Nest == /\ phase = "pump" /\ depth < GlobalLimit /\ (~Cap \/ depth < MaxDepth)
        /\ depth' = depth + 1
        /\ UNCHANGED <<owner, waiter, phase>>

FinishChain == /\ phase = "pump" /\ phase' = "return"
               /\ UNCHANGED <<depth, owner, waiter>>

Return == /\ phase = "return" /\ depth > 0
          /\ (depth > 1 \/ waiter = "ready")
          /\ depth' = depth - 1
          /\ UNCHANGED <<owner, waiter, phase>>

Work == Request \/ Release \/ ResumeDeferred \/ Nest \/ FinishChain \/ Return
Next == Work \/ (depth = 0 /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Work)
NoDeadlock == depth = 0 \/ ENABLED Work
BoundedDepth == depth <= MaxDepth
EventualReturn == <>(depth = 0)
====
