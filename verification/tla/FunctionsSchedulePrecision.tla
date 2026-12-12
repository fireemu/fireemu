----------------------- MODULE FunctionsSchedulePrecision -----------------------
EXTENDS Integers

CONSTANT Truncate
VARIABLES now, stage, source, sampled, dueMs, eventAt, registeredAt, outboxMs

vars == <<now, stage, source, sampled, dueMs, eventAt, registeredAt, outboxMs>>
Millisecond == 1000000
Instants == {-1, 0, 1, 999999, 1000000, 123456789, 999999999}
QueueTime(t) == IF t < 0 THEN 0 ELSE t \div Millisecond

Init ==
    /\ now \in Instants /\ stage = "ready"
    /\ source = "none" /\ sampled = 0 /\ dueMs = 0
    /\ eventAt = 0 /\ registeredAt = 0 /\ outboxMs = 0

Sample(kind, due) ==
    /\ stage = "ready"
    /\ IF kind = "manual" THEN due = 0 ELSE due * Millisecond <= now
    /\ sampled' = now /\ source' = kind /\ dueMs' = due
    /\ stage' = "sampled"
    /\ UNCHANGED <<now, eventAt, registeredAt, outboxMs>>

Register ==
    /\ stage = "sampled"
    /\ LET occurrence == IF source = "manual"
                         THEN IF Truncate THEN QueueTime(sampled) * Millisecond ELSE sampled
                         ELSE dueMs * Millisecond
       IN /\ eventAt' = occurrence /\ registeredAt' = occurrence
    /\ outboxMs' = QueueTime(sampled)
    /\ stage' = "registered"
    /\ UNCHANGED <<now, source, sampled, dueMs>>

Advance ==
    /\ stage \in {"sampled", "registered"}
    /\ now' \in Instants /\ now' > now
    /\ UNCHANGED <<stage, source, sampled, dueMs, eventAt, registeredAt, outboxMs>>

Deliver ==
    /\ stage = "registered" /\ stage' = "delivered"
    /\ UNCHANGED <<now, source, sampled, dueMs, eventAt, registeredAt, outboxMs>>

Next ==
    \/ \E kind \in {"manual", "scheduler"}, due \in {-1, 0, 1}: Sample(kind, due)
    \/ Register \/ Advance \/ Deliver
    \/ (stage = "delivered" /\ UNCHANGED vars)

ExactOccurrence ==
    stage \in {"registered", "delivered"} =>
        /\ eventAt = IF source = "manual" THEN sampled ELSE dueMs * Millisecond
        /\ registeredAt = eventAt

QueueDeadline ==
    stage \in {"registered", "delivered"} =>
        /\ outboxMs >= 0
        /\ IF sampled < 0 THEN outboxMs = 0
           ELSE outboxMs * Millisecond <= sampled /\ sampled < (outboxMs + 1) * Millisecond
=============================================================================
