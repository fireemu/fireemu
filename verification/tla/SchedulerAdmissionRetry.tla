----------------------- MODULE SchedulerAdmissionRetry -----------------------
EXTENDS Naturals
CONSTANT End
VARIABLES cursor, sampled, outstanding, failed
vars == <<cursor, sampled, outstanding, failed>>
Init == cursor = 0 /\ sampled = FALSE /\ outstanding = FALSE /\ failed = FALSE

RefuseAdmission ==
  /\ ~sampled /\ cursor < End /\ ~failed
  /\ UNCHANGED cursor
  /\ sampled' = FALSE
  /\ outstanding' = TRUE
  /\ failed' = TRUE

Admit ==
  /\ ~sampled /\ cursor < End
  /\ cursor' = cursor + 1
  /\ sampled' = (cursor' = End)
  /\ outstanding' = ~sampled'
  /\ failed' = FALSE

Next == RefuseAdmission \/ Admit \/ (cursor = End /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Admit)

Bounds == cursor <= End
FailureCanRetry == failed => cursor < End /\ outstanding /\ ~sampled
FailurePreservesCursor == [][(~failed /\ failed') => cursor' = cursor]_vars
EventuallyIdle == <>(cursor = End /\ ~outstanding)
=============================================================================
