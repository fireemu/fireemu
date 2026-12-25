--------------------------- MODULE SchedulerOrder ---------------------------
EXTENDS Naturals, Sequences, FiniteSets
CONSTANT Bypass
VARIABLES cap, retained, cursor, accepted, quota, sweeping, refused
vars == <<cap, retained, cursor, accepted, quota, sweeping, refused>>

Jobs == 1..2
Due == {<<1, 1>>, <<2, 1>>, <<3, 1>>, <<2, 2>>, <<3, 2>>}
Earlier(a, b) == a[1] < b[1] \/ (a[1] = b[1] /\ a[2] < b[2])
Remaining == {e \in Due : e[1] > cursor[e[2]]}
Heads == {e \in Remaining : \A f \in Remaining : f[2] = e[2] => f[1] >= e[1]}
Candidates == IF Bypass THEN {e \in Heads : quota[e[2]] > 0} ELSE Heads
Ready == {e \in Candidates : quota[e[2]] > 0 /\ (\A f \in Candidates : ~Earlier(f, e))}

Init ==
  /\ cap \in 1..3
  /\ retained \in 0..cap
  /\ cursor = [j \in Jobs |-> 0]
  /\ accepted = <<>>
  /\ quota = [j \in Jobs |-> IF retained = cap THEN 1 ELSE cap - retained]
  /\ sweeping = TRUE
  /\ refused = FALSE

Admit(e) ==
  /\ sweeping /\ e \in Ready
  /\ accepted' = Append(accepted, e)
  /\ cursor' = [cursor EXCEPT ![e[2]] = e[1]]
  /\ quota' = [quota EXCEPT ![e[2]] = @ - 1]
  /\ retained' = retained + 1
  /\ UNCHANGED <<cap, sweeping, refused>>

\* At most one transient allocation or capacity refusal per trace.
Stop ==
  /\ sweeping /\ (Ready = {} \/ ~refused)
  /\ sweeping' = FALSE
  /\ refused' = (refused \/ Ready # {})
  /\ UNCHANGED <<cap, retained, quota, cursor, accepted>>

Complete ==
  /\ ~sweeping /\ retained > 0
  /\ retained' = retained - 1
  /\ UNCHANGED <<cap, quota, cursor, accepted, sweeping, refused>>

Retry ==
  /\ ~sweeping /\ Remaining # {} /\ retained < cap
  /\ sweeping' = TRUE
  /\ quota' = [j \in Jobs |-> cap - retained]
  /\ UNCHANGED <<cap, retained, cursor, accepted, refused>>

Idle == ~sweeping /\ Remaining = {} /\ retained = 0
Step == (\E e \in Ready : Admit(e)) \/ Stop \/ Complete \/ Retry
Next == Step \/ (Idle /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Step)

OldestFirst ==
  /\ \A i \in 2..Len(accepted) : Earlier(accepted[i - 1], accepted[i])
  /\ \A i \in 1..Len(accepted), f \in Remaining : Earlier(accepted[i], f)
Conserved ==
  /\ {accepted[i] : i \in 1..Len(accepted)} = Due \ Remaining
  /\ Len(accepted) + Cardinality(Remaining) = Cardinality(Due)
  /\ \A j \in Jobs : quota[j] \in 0..cap
RefusalPreservesCursors == [][(~refused /\ refused') => cursor' = cursor]_vars
EventuallyIdle == <>Idle
=============================================================================
