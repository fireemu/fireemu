------------------------------ MODULE RtdbSseNotify ------------------------------
EXTENDS Naturals, Sequences

CONSTANT Fault
VARIABLES phase, generation, owner, attached, queue, retained, admitted, wire, exhausted

vars == <<phase, generation, owner, attached, queue, retained, admitted, wire, exhausted>>
Generations == 1..2
CountLimit == 2
ByteLimit == 3
Record(kind, by, cost) == [kind |-> kind, by |-> by, cost |-> cost]
Initial == Record("initial", generation, 0)
Terminal == Record("terminal", generation, 0)

RECURSIVE Charge(_)
Charge(items) == IF items = <<>> THEN 0 ELSE Head(items).cost + Charge(Tail(items))

Init ==
  /\ phase = "idle"
  /\ generation = 1
  /\ owner = FALSE
  /\ attached = FALSE
  /\ queue = <<>>
  /\ retained = 0
  /\ admitted = <<>>
  /\ wire = <<>>
  /\ exhausted = FALSE

Open(eligible, room) ==
  /\ phase = "idle"
  /\ phase' = IF room THEN "initial" ELSE "closed"
  /\ owner' = (eligible /\ room)
  /\ attached' = owner'
  /\ UNCHANGED <<generation, queue, retained, admitted, wire, exhausted>>

Admit(kind, by, cost, room) ==
  LET item == Record(kind, by, cost)
      fits == /\ room
              /\ Len(queue) < CountLimit
              /\ (retained + cost <= ByteLimit \/ Fault = "overbook")
  IN /\ phase \in {"initial", "live"}
     /\ ~exhausted
     /\ kind = "keepalive" \/ attached \/ Fault = "unauthorized"
     /\ by = generation \/ Fault = "stale"
     /\ Len(admitted) < 4
     /\ exhausted' = ~fits
     /\ attached' = (attached /\ (fits \/ Fault = "stayAttached"))
     /\ queue' = IF fits THEN Append(queue, item) ELSE queue
     /\ retained' = IF fits THEN retained + cost ELSE retained
     /\ admitted' = IF fits THEN Append(admitted, item) ELSE admitted
     /\ UNCHANGED <<phase, generation, owner, wire>>

Snapshot ==
  /\ phase = "initial"
  /\ wire' = Append(wire, Initial)
  /\ phase' = "live"
  /\ UNCHANGED <<generation, owner, attached, queue, retained, admitted, exhausted>>

Send ==
  /\ phase = "live" \/ (phase = "initial" /\ Fault = "early")
  /\ queue # <<>>
  /\ LET last == Fault = "reorder" /\ Len(queue) = 2
         sent == IF last THEN queue[2] ELSE Head(queue)
     IN /\ queue' = IF last THEN <<Head(queue)>> ELSE Tail(queue)
        /\ retained' = retained - sent.cost
        /\ wire' = Append(wire, sent)
  /\ UNCHANGED <<phase, generation, owner, attached, admitted, exhausted>>

Finish ==
  /\ phase = "live"
  /\ exhausted
  /\ queue = <<>>
  /\ phase' = "closed"
  /\ owner' = FALSE
  /\ attached' = FALSE
  /\ wire' = Append(wire, Terminal)
  /\ UNCHANGED <<generation, queue, retained, admitted, exhausted>>

Disconnect ==
  /\ phase \in {"initial", "live"}
  /\ phase' = "closed"
  /\ owner' = FALSE
  /\ attached' = FALSE
  /\ queue' = <<>>
  /\ retained' = IF Fault = "leak" THEN retained ELSE 0
  /\ UNCHANGED <<generation, admitted, wire, exhausted>>

Reuse ==
  /\ phase = "closed"
  /\ generation = 1
  /\ generation' = 2
  /\ phase' = "idle"
  /\ admitted' = <<>>
  /\ wire' = <<>>
  /\ exhausted' = FALSE
  /\ UNCHANGED <<owner, attached, queue, retained>>

Next ==
  \/ \E eligible, room \in BOOLEAN : Open(eligible, room)
  \/ \E by \in Generations : Admit("keepalive", by, 0, TRUE)
  \/ \E by \in Generations, cost \in 1..2, room \in BOOLEAN : Admit("update", by, cost, room)
  \/ Snapshot
  \/ Send
  \/ Finish
  \/ Disconnect
  \/ Reuse
  \/ /\ phase = "closed"
     /\ generation = 2
     /\ UNCHANGED vars

Capacity == Len(queue) <= CountLimit /\ retained \in 0..ByteLimit
ExactOwnership == retained = Charge(queue) /\ (phase \in {"idle", "closed"} => queue = <<>>)
FirstSnapshot == wire # <<>> => wire[1] = Initial
Fifo ==
  \A i \in 2..Len(wire) :
    /\ wire[i] # Terminal => i - 1 <= Len(admitted) /\ wire[i] = admitted[i - 1]
    /\ wire[i] = Terminal => phase = "closed" /\ i = Len(wire) /\ i = Len(admitted) + 2
SameGeneration == \A items \in {wire, queue} : \A i \in DOMAIN items : items[i].by = generation
DetachedWhenExhausted == attached = (owner /\ phase \in {"initial", "live"} /\ ~exhausted)
OnlyOwner == (phase \in {"initial", "live"} /\ ~owner) =>
               \A i \in DOMAIN admitted : admitted[i].kind = "keepalive"
=============================================================================
