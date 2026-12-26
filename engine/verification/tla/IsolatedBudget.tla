---- MODULE IsolatedBudget ----
EXTENDS Naturals
CONSTANTS ResetOnPublish, CheckToken
VARIABLES crashes, started, alive, workerPaused, curTimer, lateTimer, expected
vars == <<crashes, started, alive, workerPaused, curTimer, lateTimer, expected>>
Init == /\ crashes = 0 /\ expected = 0
        /\ curTimer = FALSE /\ lateTimer = FALSE
        /\ started = FALSE /\ alive = FALSE /\ workerPaused = FALSE
Invoke == /\ workerPaused = FALSE /\ started' = TRUE /\ alive' = TRUE
          /\ UNCHANGED <<crashes, workerPaused, curTimer, lateTimer, expected>>
Crash == /\ alive /\ alive' = FALSE /\ UNCHANGED started
         /\ crashes' = crashes + 1 /\ expected' = expected + 1
         /\ workerPaused' = (crashes' = 6)
         /\ curTimer' = IF workerPaused' THEN TRUE ELSE curTimer
         /\ UNCHANGED lateTimer
\* An invocation can open the next window before the queued callback runs.
Expire == /\ workerPaused /\ curTimer /\ curTimer' = FALSE /\ lateTimer' = TRUE
          /\ crashes' = 0 /\ expected' = 0 /\ started' = TRUE /\ alive' = TRUE /\ workerPaused' = FALSE
FireCur == /\ curTimer /\ curTimer' = FALSE /\ UNCHANGED lateTimer
           /\ crashes' = 0 /\ expected' = 0 /\ workerPaused' = FALSE
           /\ UNCHANGED <<started, alive>>
FireLate == /\ lateTimer /\ lateTimer' = FALSE /\ UNCHANGED curTimer
            /\ crashes' = IF CheckToken THEN crashes ELSE 0
            /\ workerPaused' = IF CheckToken THEN workerPaused ELSE FALSE
            /\ UNCHANGED <<started, alive, expected>>
\* A warm replacement stays started; any prior pause timer becomes stale rather than cancelled.
Publish == /\ started' = alive /\ UNCHANGED alive
           /\ crashes' = IF ResetOnPublish THEN 0 ELSE crashes
           /\ workerPaused' = IF ResetOnPublish THEN FALSE ELSE workerPaused
           /\ lateTimer' = (lateTimer \/ curTimer) /\ curTimer' = FALSE
           /\ expected' = 0
ResetOrStop == /\ started' = FALSE /\ alive' = FALSE /\ workerPaused' = FALSE
               /\ crashes' = 0 /\ curTimer' = FALSE /\ lateTimer' = FALSE /\ expected' = 0
Next == Invoke \/ Crash \/ Publish \/ Expire \/ FireCur \/ FireLate \/ ResetOrStop
Cold == started = FALSE => (crashes = 0 /\ workerPaused = FALSE /\ alive = FALSE)
Reported == workerPaused = (crashes = 6)
Preserved == expected = crashes
====
