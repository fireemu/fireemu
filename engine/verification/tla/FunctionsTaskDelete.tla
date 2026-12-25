------------------------- MODULE FunctionsTaskDelete -------------------------
EXTENDS Naturals

CONSTANTS Emulator, LeaseDeleted
VARIABLES phase, deletionAcknowledged, cancelledBeforeLease, attempts, arrivals
vars == <<phase, deletionAcknowledged, cancelledBeforeLease, attempts, arrivals>>

Init ==
  /\ phase = "pending"
  /\ deletionAcknowledged = FALSE
  /\ cancelledBeforeLease = FALSE
  /\ attempts = 0
  /\ arrivals = 1

DeletePending ==
  /\ phase = "pending"
  /\ phase' = "cancelled"
  /\ cancelledBeforeLease' = TRUE
  /\ deletionAcknowledged' = TRUE
  /\ UNCHANGED <<attempts, arrivals>>

DeleteEmulatorKnown ==
  /\ Emulator
  /\ ~deletionAcknowledged
  /\ phase \in {"running", "completed"}
  /\ deletionAcknowledged' = TRUE
  /\ UNCHANGED <<phase, cancelledBeforeLease, attempts, arrivals>>

Lease ==
  /\ (phase = "pending" \/ (LeaseDeleted /\ phase = "cancelled"))
  /\ phase' = "running"
  /\ attempts' = attempts + 1
  /\ UNCHANGED <<deletionAcknowledged, cancelledBeforeLease, arrivals>>

Complete ==
  /\ phase = "running"
  /\ phase' = "completed"
  /\ UNCHANGED <<deletionAcknowledged, cancelledBeforeLease, attempts, arrivals>>

Idle == UNCHANGED vars
Spec == Init /\ [][DeletePending \/ DeleteEmulatorKnown \/ Lease \/ Complete \/ Idle]_vars
PendingDeletionPreventsDelivery == cancelledBeforeLease => attempts = 0
ArrivalAccounting == arrivals = 1
=============================================================================
