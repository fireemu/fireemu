----------------------------- MODULE PubsubRestUnsigned -----------------------------
(* One subscription and one message at the REST admission boundary. Number classes abstract wire spelling and size.
   The public differential observes the actual parser diagnostics and retries. *)
EXTENDS Naturals

CONSTANT Flaw
VARIABLES broker, before, reply

vars == <<broker, before, reply>>
Profiles == {"Emulator", "Strict"}
Operations == {"Create", "Patch", "Pull", "Modify"}
Numbers == {"Missing", "Zero", "Positive", "MaximumU32", "AboveU32", "OnlyU64", "LargeFloat", "NegativeZero"}
Generations == 0..2

Init ==
  /\ broker = [exists |-> FALSE, deadline |-> "Unset", message |-> "Empty", lease |-> "Unset", generation |-> 0]
  /\ before = broker
  /\ reply = [operation |-> "None", expected |-> TRUE, accepted |-> TRUE, stale |-> FALSE]

TypeOK ==
  /\ broker \in [exists: BOOLEAN, deadline: {"Unset", "Default", "Positive"},
                 message: {"Empty", "Available", "Leased", "Acked"}, lease: {"Unset", "Positive"}, generation: Generations]
  /\ IF broker.message = "Leased" THEN broker.generation > 0 /\ broker.lease = "Positive" ELSE broker.lease = "Unset"
  /\ broker.exists = (broker.deadline # "Unset")
  /\ broker.message # "Empty" => broker.exists

Expected(profile, op, number) ==
  CASE op \in {"Create", "Patch"} -> number \in {"Missing", "Zero", "Positive"}
    [] op = "Pull" /\ profile = "Emulator" -> number \notin {"LargeFloat", "NegativeZero"}
    [] op = "Pull" -> number \in {"Positive", "MaximumU32", "AboveU32"}
    [] profile = "Emulator" -> number \in {"Zero", "Positive", "MaximumU32"}
    [] OTHER -> number \in {"Missing", "Zero", "Positive"}

Interpreted(number) ==
  IF Flaw = "NegativeZeroAsInteger" /\ number = "NegativeZero" THEN "Zero" ELSE number

Admitted(profile, op, number) ==
  Expected(profile, op, Interpreted(number))
  \/ (Flaw = "FloatIsInteger" /\ profile = "Emulator" /\ op = "Pull" /\ number = "LargeFloat")

Apply(op, number, token) ==
  CASE op \in {"Create", "Patch"} ->
         [broker EXCEPT !.exists = TRUE, !.deadline = IF number = "Positive" THEN "Positive" ELSE "Default"]
    [] op = "Pull" /\ number # "Zero" /\ broker.message = "Available" /\ broker.generation < 2 ->
         [broker EXCEPT !.message = "Leased", !.lease = "Positive", !.generation = @ + 1]
    [] op = "Modify" /\ number \in {"Zero", "Missing"} /\ broker.message = "Leased" /\ token = broker.generation ->
         [broker EXCEPT !.message = "Available", !.lease = "Unset"]
    [] OTHER -> broker

Request(profile, op, number, token) ==
  /\ broker.exists = (op # "Create")
  /\ before' = broker
  /\ reply' = [operation |-> op, expected |-> Expected(profile, op, number),
                accepted |-> Admitted(profile, op, number), stale |-> FALSE]
  /\ broker' = IF reply'.accepted THEN Apply(op, Interpreted(number), token)
                ELSE IF Flaw = "CommitRejected" THEN Apply(op, "Positive", token) ELSE broker

Publish ==
  /\ broker.exists /\ broker.message = "Empty"
  /\ broker' = [broker EXCEPT !.message = "Available"]
  /\ before' = broker
  /\ reply' = [operation |-> "Publish", expected |-> TRUE, accepted |-> TRUE, stale |-> FALSE]

Ack(token) ==
  /\ broker.message = "Leased"
  /\ before' = broker
  /\ reply' = [operation |-> "Ack", expected |-> TRUE, accepted |-> TRUE, stale |-> token # broker.generation]
  /\ broker' = IF ~reply'.stale \/ Flaw = "StaleAck"
                THEN [broker EXCEPT !.message = "Acked", !.lease = "Unset"] ELSE broker

Next ==
  \/ \E profile \in Profiles, op \in Operations, number \in Numbers, token \in Generations : Request(profile, op, number, token)
  \/ Publish
  \/ \E token \in Generations : Ack(token)

Spec == Init /\ [][Next]_vars
ExactAdmission == reply.accepted = reply.expected
RejectedRequestsPreserveBroker == ~reply.accepted => broker = before
StaleAckPreservesBroker == reply.stale => broker = before
======================================================================================
