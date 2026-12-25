------------------------------- MODULE ArenaAllocationFailure -------------------------------
(* Helpers share one arena. The caller must still see unsuccessful allocation
   attempts after nested helpers return or rewind their temporary allocations. *)
EXTENDS Naturals
CONSTANT ClearOnReset
VARIABLES live, nesting, reported, sawRejection
vars == <<live, nesting, reported, sawRejection>>

Init == /\ live = FALSE /\ nesting = 0 /\ reported = FALSE /\ sawRejection = FALSE

InitArena ==
  /\ ~live
  /\ live' = TRUE /\ nesting' = 0 /\ reported' = FALSE /\ sawRejection' = FALSE

EnterHelper == /\ live /\ nesting < 2 /\ nesting' = nesting + 1
               /\ UNCHANGED <<live, reported, sawRejection>>
LeaveHelper == /\ live /\ nesting > 0 /\ nesting' = nesting - 1
               /\ UNCHANGED <<live, reported, sawRejection>>

RejectAllocation == /\ live /\ reported' = TRUE /\ sawRejection' = TRUE
                    /\ UNCHANGED <<live, nesting>>
SucceedAllocation == live /\ UNCHANGED vars
Rewind == /\ live /\ reported' = IF ClearOnReset THEN FALSE ELSE reported
          /\ UNCHANGED <<live, nesting, sawRejection>>

Destroy == /\ live /\ nesting = 0
           /\ live' = FALSE /\ reported' = FALSE /\ sawRejection' = FALSE /\ UNCHANGED nesting

Next == InitArena \/ EnterHelper \/ LeaveHelper \/ RejectAllocation \/ SucceedAllocation \/ Rewind \/ Destroy
Spec == Init /\ [][Next]_vars

ReportsFailureForLifetime == reported = sawRejection
=============================================================================
