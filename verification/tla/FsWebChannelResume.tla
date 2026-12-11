--------------------------- MODULE FsWebChannelResume ---------------------------
EXTENDS Naturals, Sequences

CONSTANT Fault
VARIABLES turn, sockets, ready

vars == <<turn, sockets, ready>>
Slots == 1..2
MaxTurn == 3
MaxGeneration == 2
Empty == [phase |-> "closed", generation |-> 0, mark |-> 0, wire |-> <<>>]
Ref(slot) == [slot |-> slot, generation |-> sockets[slot].generation]
Reply(ref, tag, issued, marked) == [generation |-> ref.generation, tag |-> tag, turn |-> issued, mark |-> marked]

Init == /\ turn = 0
        /\ sockets = [slot \in Slots |-> Empty]
        /\ ready = {}

Open(slot) ==
  /\ sockets[slot].phase = "closed"
  /\ sockets[slot].generation < MaxGeneration
  /\ sockets' = [sockets EXCEPT ![slot] = [Empty EXCEPT !.phase = "held", !.generation = sockets[slot].generation + 1]]
  /\ UNCHANGED <<turn, ready>>

Complete(slot, buffer) ==
  /\ sockets[slot].phase = "held"
  /\ sockets' = [sockets EXCEPT ![slot].phase = IF buffer THEN "pending" ELSE "live",
                                 ![slot].mark = turn,
                                 ![slot].wire = <<Reply(Ref(slot), "body", turn, turn)>>]
  /\ ready' = IF Fault = "immediate" /\ buffer THEN ready \cup {Ref(slot)} ELSE ready
  /\ UNCHANGED turn

StartTurn ==
  /\ ready = {}
  /\ turn < MaxTurn
  /\ turn' = turn + 1
  /\ ready' = {Ref(slot) : slot \in {i \in Slots : sockets[i].phase = "pending"}}
  /\ UNCHANGED sockets

Dispatch(ref) ==
  /\ ref \in ready
  /\ ready' = ready \ {ref}
  /\ LET slot == ref.slot
         valid == sockets[slot].phase = "pending" /\ sockets[slot].generation = ref.generation
         mark == sockets[slot].mark
         first == Reply(ref, "readiness", turn, mark)
         second == Reply(ref, "missing", turn, mark)
     IN sockets' =
       IF valid \/ (Fault = "stale" /\ sockets[slot].phase # "closed")
       THEN [sockets EXCEPT ![slot].phase = "live",
                            ![slot].wire = IF Fault = "reorder" THEN @ \o <<second, first>> ELSE @ \o <<first, second>>]
       ELSE sockets
  /\ UNCHANGED turn

Close(slot) ==
  /\ sockets[slot].phase # "closed"
  /\ sockets' = [sockets EXCEPT ![slot].phase = "closed", ![slot].wire = <<>>]
  /\ UNCHANGED <<turn, ready>>

Next ==
  \/ \E slot \in Slots : Open(slot) \/ Close(slot)
  \/ \E slot \in Slots, buffer \in BOOLEAN : Complete(slot, buffer)
  \/ StartTurn
  \/ \E ref \in ready : Dispatch(ref)
  \/ /\ turn = MaxTurn
     /\ ready = {}
     /\ UNCHANGED vars

LaterTurn == \A slot \in Slots : \A i \in 2..Len(sockets[slot].wire) :
              sockets[slot].wire[i].mark < sockets[slot].wire[i].turn
SameGeneration == \A slot \in Slots : \A i \in DOMAIN sockets[slot].wire :
                   sockets[slot].wire[i].generation = sockets[slot].generation
WireOrder == \A slot \in Slots :
  LET wire == sockets[slot].wire
  IN /\ Len(wire) \in {0, 1, 3}
     /\ Len(wire) > 0 => wire[1].tag = "body"
     /\ Len(wire) = 3 => wire[2].tag = "readiness" /\ wire[3].tag = "missing"
=============================================================================
