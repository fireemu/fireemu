----------------- MODULE FunctionsTaskAttemptIdentity -----------------
EXTENDS Naturals

CONSTANT ReuseIdentity
VARIABLES attempt, state, previous, executions, staleAccepted
vars == <<attempt, state, previous, executions, staleAccepted>>

Init ==
  /\ attempt = 1
  /\ state = "running"
  /\ previous = 0
  /\ executions = 0
  /\ staleAccepted = FALSE

Expire ==
  /\ attempt = 1
  /\ state = "running"
  /\ state' = "waiting"
  /\ UNCHANGED <<attempt, previous, executions, staleAccepted>>

Retry ==
  /\ state = "waiting"
  /\ attempt' = 2
  /\ state' = "running"
  /\ UNCHANGED <<previous, executions, staleAccepted>>

Identity(n) == IF ReuseIdentity THEN 1 ELSE n

OldResponse ==
  /\ attempt = 2
  /\ state = "running"
  /\ IF Identity(1) = Identity(attempt) THEN
        /\ staleAccepted' = TRUE
        /\ previous' = 404
        /\ executions' = executions + 1
        /\ state' = "done"
     ELSE
        /\ UNCHANGED <<state, previous, executions, staleAccepted>>
  /\ UNCHANGED attempt

CurrentResponse ==
  /\ attempt = 2
  /\ state = "running"
  /\ state' = "done"
  /\ UNCHANGED <<attempt, previous, executions, staleAccepted>>

Idle == UNCHANGED vars
Spec == Init /\ [][Expire \/ Retry \/ OldResponse \/ CurrentResponse \/ Idle]_vars
OnlyCurrentAttemptSettles == ~staleAccepted /\ previous = 0 /\ executions = 0
==========================================================================
