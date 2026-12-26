----------------------- MODULE FunctionsTaskRetry -----------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS ForgetResponse, IgnoreWait, IgnoreBudget, IgnoreLeaseBudget, RecheckSchedule, MaxAttempts, Budget, MaxTime
VARIABLES wallBeforeSchedule, now, attempt, phase, due, attemptStart, previous, executions, outcomes
vars == <<wallBeforeSchedule, now, attempt, phase, due, attemptStart, previous, executions, outcomes>>

Init ==
  /\ wallBeforeSchedule = FALSE
  /\ now = 0
  /\ attempt = 1
  /\ phase = "running"
  /\ due = 0
  /\ attemptStart = 0
  /\ previous = 0
  /\ executions = 0
  /\ outcomes = <<>>

Tick ==
  /\ now < MaxTime
  /\ now' = now + 1
  /\ UNCHANGED <<wallBeforeSchedule, attempt, phase, due, attemptStart, previous, executions, outcomes>>

Delay(n) == 2 ^ (n - 1)
Doubled(n) == 2 ^ n
Fail(status) ==
  /\ phase = "running"
  /\ phase' = "waiting"
  /\ due' = now + Delay(attempt)
  /\ previous' = IF status # 0 \/ ForgetResponse THEN status ELSE previous
  /\ executions' = IF status > 0 /\ status < 500 THEN executions + 1 ELSE executions
  /\ outcomes' = Append(outcomes, status)
  /\ UNCHANGED <<wallBeforeSchedule, now, attempt, attemptStart>>

FirstBackoff == phase = "running" /\ attempt = 1 => \A status \in {0, 404, 503} : ENABLED (Fail(status) /\ due' = now + 1)

PromoteRetry ==
  /\ phase = "waiting"
  /\ (IgnoreWait \/ now >= due)
  /\ (IgnoreBudget \/ attempt < MaxAttempts \/ now <= Budget)
  /\ phase' = "pending"
  /\ UNCHANGED <<wallBeforeSchedule, now, attempt, due, attemptStart, previous, executions, outcomes>>

LeaseRetry ==
  /\ phase = "pending"
  /\ (IgnoreLeaseBudget \/ IgnoreBudget \/ attempt < MaxAttempts \/ now <= Budget)
  /\ (~RecheckSchedule \/ ~wallBeforeSchedule)
  /\ phase' = "running"
  /\ attempt' = attempt + 1
  /\ attemptStart' = now
  /\ UNCHANGED <<wallBeforeSchedule, now, due, previous, executions, outcomes>>

Expire ==
  /\ phase \in {"pending", "waiting"}
  /\ attempt >= MaxAttempts
  /\ now > Budget
  /\ phase' = "done"
  /\ UNCHANGED <<wallBeforeSchedule, now, attempt, due, attemptStart, previous, executions, outcomes>>

Responses == SelectSeq(outcomes, LAMBDA value : value # 0)
LastActualResponse == previous = IF Len(Responses) = 0 THEN 0 ELSE Responses[Len(Responses)]
ExecutionCount == executions = Cardinality({i \in 1..Len(outcomes) : outcomes[i] > 0 /\ outcomes[i] < 500})
NoEarlyRetry == phase = "running" => attemptStart >= due
WithinBudget == attempt > MaxAttempts => attemptStart <= Budget

RetryIgnoresInitialSchedule == (phase = "pending" /\ (attempt < MaxAttempts \/ now <= Budget)) => ENABLED LeaseRetry

RewindWall ==
  /\ ~wallBeforeSchedule
  /\ wallBeforeSchedule' = TRUE
  /\ UNCHANGED <<now, attempt, phase, due, attemptStart, previous, executions, outcomes>>

Idle == UNCHANGED vars
Spec == Init /\ [][Tick \/ RewindWall \/ (\E code \in {0, 404, 503} : Fail(code)) \/ PromoteRetry \/ LeaseRetry \/ Expire \/ Idle]_vars
==========================================================================
