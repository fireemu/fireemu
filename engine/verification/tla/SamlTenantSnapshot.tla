---------------------------- MODULE SamlTenantSnapshot ---------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES live, snapshot, captured, before, result

Tenants == {"first", "second"}
Empty == [present |-> FALSE, value |-> 0, sequence |-> 0]
TenantState == {Empty} \cup [present : {TRUE}, value : 0..2, sequence : 0..2]
Registry == [Tenants -> TenantState]
Blank == [t \in Tenants |-> Empty]
Recreated == [Empty EXCEPT !.present = TRUE]

Init ==
  /\ live = Blank
  /\ snapshot = Blank
  /\ captured = FALSE
  /\ before = Blank
  /\ result = "initial"

Edit(t, value) ==
  /\ live[t].present
  /\ live' = [live EXCEPT ![t].value = value,
                           ![t].sequence = IF value = 0 \/ @ = 2 THEN @ ELSE @ + 1]
  /\ result' = "edit"
  /\ UNCHANGED <<snapshot, captured, before>>

Membership(t, present) ==
  /\ live[t].present # present
  /\ live' = [live EXCEPT ![t] = IF present THEN Recreated ELSE Empty]
  /\ result' = "membership"
  /\ UNCHANGED <<snapshot, captured, before>>

Capture ==
  /\ snapshot' = live
  /\ captured' = TRUE
  /\ result' = "capture"
  /\ UNCHANGED <<live, before>>

Restore(ok) ==
  /\ captured
  /\ LET target == [t \in Tenants |->
    IF ~snapshot[t].present THEN Empty
    ELSE IF Fault = "rewind" THEN snapshot[t]
    ELSE IF live[t].present THEN live[t] ELSE Recreated]
     IN /\ live' = IF ok THEN target ELSE
                  IF Fault = "partial" THEN [live EXCEPT !["first"] = target["first"]] ELSE live
        /\ before' = live
        /\ result' = IF ok THEN "restored" ELSE "failed"
        /\ UNCHANGED <<snapshot, captured>>

Next ==
  \/ \E t \in Tenants, value \in 0..2: Edit(t, value)
  \/ \E t \in Tenants, present \in BOOLEAN: Membership(t, present)
  \/ Capture
  \/ \E ok \in BOOLEAN: Restore(ok)

Typed == /\ live \in Registry /\ snapshot \in Registry /\ captured \in BOOLEAN /\ before \in Registry
         /\ result \in {"initial", "edit", "membership", "capture", "restored", "failed"}

RestoreUsesLiveProviders ==
  result = "restored" =>
    \A t \in Tenants:
      live[t] = (IF ~snapshot[t].present THEN Empty
                 ELSE IF before[t].present THEN before[t] ELSE Recreated)

FailedRestoreIsInvisible == result = "failed" => live = before

=================================================================================
