------------------------- MODULE PubsubSnapshotClock -------------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES open, clock, snapshot, lease, high, deliveryHigh, phase, stale

vars == <<open, clock, snapshot, lease, high, deliveryHigh, phase, stale>>

Init ==
  /\ open \in BOOLEAN
  /\ clock = 0 /\ high = 0 /\ deliveryHigh = 0
  /\ snapshot = open /\ lease = open
  /\ phase = "idle" /\ stale = FALSE

(* One successful control request, including requests that rewind the clock.
   Pull lease time includes a wall offset while the shared logical clock stands still. *)
Commit(target, offset) ==
  /\ phase = "idle"
  /\ (target < clock => offset = 0)
  /\ clock' = target
  /\ high' = IF target > high THEN target ELSE high
  /\ deliveryHigh' = IF target + offset > deliveryHigh THEN target + offset ELSE deliveryHigh
  /\ IF open /\ Fault # "skip"
     THEN /\ snapshot' = (snapshot /\ target < 3)
          /\ lease' = (lease /\ target + offset < 2)
     ELSE UNCHANGED <<snapshot, lease>>
  /\ stale' = (open /\ Fault # "noWake")
  /\ phase' = "committed"
  /\ UNCHANGED open

Reject ==
  /\ phase = "idle"
  /\ phase' = "refused"
  /\ UNCHANGED <<open, clock, snapshot, lease, high, deliveryHigh, stale>>

Poll ==
  /\ phase # "idle"
  /\ phase' = "idle" /\ stale' = FALSE
  /\ UNCHANGED <<open, clock, snapshot, lease, high, deliveryHigh>>

Next == (\E t \in 0..3, d \in 0..1 : Commit(t,d)) \/ Reject \/ Poll
Spec == Init /\ [][Next]_vars /\ WF_vars(Poll)
Expired == /\ snapshot = (open /\ high < 3)
           /\ lease = (open /\ deliveryHigh < 2)
Wake == stale = (open /\ phase = "committed")
Bounded == clock <= high /\ high <= deliveryHigh
Rescanned == stale ~> ~stale
=============================================================================
