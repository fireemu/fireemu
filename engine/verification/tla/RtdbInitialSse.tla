------------------------------ MODULE RtdbInitialSse ------------------------------
EXTENDS Naturals, Sequences

CONSTANT Fault

VARIABLES phase, authorized, generation, wire

vars == <<phase, authorized, generation, wire>>
MaxGeneration == 2
Init ==
  /\ phase = "idle"
  /\ authorized = FALSE
  /\ generation = 1
  /\ wire = <<>>

Prepare(allow) ==
  /\ phase = "idle"
  /\ phase' = IF allow \/ Fault = "unchecked" THEN "prepared" ELSE "refused"
  /\ authorized' = allow
  /\ UNCHANGED <<generation, wire>>

Publish(ref, queued) ==
  /\ phase = "prepared"
  /\ ref = generation
  /\ phase' = IF queued THEN "live" ELSE "closed"
  /\ wire' = IF queued THEN <<"head", "put">>
             ELSE IF Fault = "earlyHead" THEN <<"head">> ELSE <<>>
  /\ UNCHANGED <<authorized, generation>>

Close ==
  /\ phase \in {"idle", "prepared", "live", "refused"}
  /\ phase' = "closed"
  /\ UNCHANGED <<authorized, generation, wire>>

Reuse ==
  /\ phase = "closed"
  /\ generation < MaxGeneration
  /\ generation' = generation + 1
  /\ phase' = "idle"
  /\ authorized' = FALSE
  /\ wire' = <<>>

Next ==
  \/ \E allow \in BOOLEAN : Prepare(allow)
  \/ \E ref \in 1..MaxGeneration, queued \in BOOLEAN : Publish(ref, queued)
  \/ Close
  \/ Reuse
  \/ /\ phase = "closed"
     /\ generation = MaxGeneration
     /\ UNCHANGED vars

AuthorizedPublication == wire # <<>> => authorized
CompleteInitialResponse == wire \in {<<>>, <<"head", "put">>}
=====================================================================================
