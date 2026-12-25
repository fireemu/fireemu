--------------------------- MODULE FsWebChannelResume ---------------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANT Fault
VARIABLES turn, sockets, batches

vars == <<turn, sockets, batches>>
Slots == 1..2
MaxTurn == 3
MaxGeneration == 2
Budget == 1
Empty == [phase |-> "closed", generation |-> 0, serial |-> 0, blocked |-> FALSE, mark |-> 0, wire |-> <<>>]
Ref(slot) == [slot |-> slot, generation |-> sockets[slot].generation, serial |-> sockets[slot].serial]
Reply(ref, tag, issued, marked, blocked) ==
  [generation |-> ref.generation, serial |-> ref.serial, tag |-> tag, turn |-> issued, mark |-> marked, blocked |-> blocked]
Eligible == {Ref(i) : i \in {slot \in Slots : sockets[slot].phase = "pending" /\ ~sockets[slot].blocked}}

Init == /\ turn = 0
        /\ sockets = [slot \in Slots |-> Empty]
        /\ batches = <<>>

Open(slot) ==
  /\ sockets[slot].phase = "closed"
  /\ sockets[slot].generation < MaxGeneration
  /\ sockets' = [sockets EXCEPT ![slot] = [Empty EXCEPT !.phase = "held", !.generation = sockets[slot].generation + 1]]
  /\ UNCHANGED <<turn, batches>>

HoldAgain(slot) ==
  /\ sockets[slot].phase = "live"
  /\ sockets[slot].serial < 2
  /\ sockets' = [sockets EXCEPT ![slot].phase = "held", ![slot].wire = <<>>]
  /\ UNCHANGED <<turn, batches>>

Block(slot) ==
  /\ sockets[slot].phase = "pending"
  /\ sockets' = [sockets EXCEPT ![slot].blocked = ~@]
  /\ UNCHANGED <<turn, batches>>

Complete(slot, buffer) ==
  /\ sockets[slot].phase = "held"
  /\ LET fresh == [Ref(slot) EXCEPT !.serial = @ + 1]
     IN /\ sockets' = [sockets EXCEPT ![slot].phase = IF buffer THEN "pending" ELSE "live",
                                      ![slot].serial = fresh.serial,
                                      ![slot].mark = turn,
                                      ![slot].wire = <<Reply(fresh, "body", turn, turn, FALSE)>>]
        /\ batches' = IF Fault = "immediate" /\ buffer THEN Append(batches, {fresh}) ELSE batches
  /\ UNCHANGED turn

StartTurn ==
  /\ turn < MaxTurn
  /\ Len(batches) < 2
  /\ turn' = turn + 1
  /\ \E candidates \in SUBSET Eligible :
       /\ (Fault = "budget" \/ Cardinality(candidates) <= Budget)
       /\ (Eligible # {} => candidates # {})
       /\ batches' = Append(batches, candidates)
  /\ UNCHANGED sockets

LeaveTurn ==
  /\ Len(batches) > 0
  /\ batches[Len(batches)] = {}
  /\ batches' = SubSeq(batches, 1, Len(batches) - 1)
  /\ UNCHANGED <<sockets, turn>>

Dispatch(ref) ==
  /\ Len(batches) > 0
  /\ ref \in batches[Len(batches)]
  /\ batches' = [batches EXCEPT ![Len(batches)] = @ \ {ref}]
  /\ LET slot == ref.slot
         sameConnection == sockets[slot].generation = ref.generation
         pending == sockets[slot].phase = "pending"
         sameResume == sockets[slot].serial = ref.serial
         blocked == sockets[slot].blocked
         valid == pending /\ sameConnection /\ sameResume /\ ~blocked
         mark == sockets[slot].mark
         first == Reply(ref, "readiness", turn, mark, blocked)
         second == Reply(ref, "missing", turn, mark, blocked)
     IN sockets' =
       IF valid \/ (Fault = "stale" /\ sockets[slot].phase # "closed")
                \/ (Fault = "staleTicket" /\ pending /\ sameConnection /\ ~blocked)
                \/ (Fault = "blocked" /\ pending /\ sameConnection /\ sameResume)
       THEN [sockets EXCEPT ![slot].phase = "live",
                            ![slot].wire = IF Fault = "reorder" THEN @ \o <<second, first>> ELSE @ \o <<first, second>>]
       ELSE sockets
  /\ UNCHANGED turn

Close(slot) ==
  /\ sockets[slot].phase # "closed"
  /\ sockets' = [sockets EXCEPT ![slot].phase = "closed", ![slot].wire = <<>>]
  /\ UNCHANGED <<turn, batches>>

Next ==
  \/ \E slot \in Slots : Open(slot) \/ Close(slot) \/ HoldAgain(slot) \/ Block(slot)
  \/ \E slot \in Slots, buffer \in BOOLEAN : Complete(slot, buffer)
  \/ StartTurn
  \/ LeaveTurn
  \/ /\ Len(batches) > 0
     /\ \E ref \in batches[Len(batches)] : Dispatch(ref)
  \/ /\ turn = MaxTurn
     /\ Len(batches) = 0
     /\ UNCHANGED vars

LaterTurn == \A slot \in Slots : \A i \in 2..Len(sockets[slot].wire) :
              sockets[slot].wire[i].mark < sockets[slot].wire[i].turn
SameGeneration == \A slot \in Slots : \A i \in DOMAIN sockets[slot].wire :
                   sockets[slot].wire[i].generation = sockets[slot].generation
SameResume == \A slot \in Slots : \A i \in DOMAIN sockets[slot].wire :
               sockets[slot].wire[i].serial = sockets[slot].serial
NoPausedDispatch == \A slot \in Slots : \A i \in DOMAIN sockets[slot].wire : ~sockets[slot].wire[i].blocked
BoundedBatch == \A i \in DOMAIN batches : Cardinality(batches[i]) <= Budget
WireOrder == \A slot \in Slots :
  LET wire == sockets[slot].wire
  IN /\ Len(wire) \in {0, 1, 3}
     /\ Len(wire) > 0 => wire[1].tag = "body"
     /\ Len(wire) = 3 => wire[2].tag = "readiness" /\ wire[3].tag = "missing"
=============================================================================
