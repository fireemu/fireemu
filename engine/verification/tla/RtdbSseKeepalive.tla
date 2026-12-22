----------------------------- MODULE RtdbSseKeepalive -----------------------------
EXTENDS Naturals, Integers, Sequences

CONSTANT Fault
VARIABLES phase, gen, now, started, mark, pending, wire, sent, ended

vars == <<phase, gen, now, started, mark, pending, wire, sent, ended>>
Period == 2
Capacity == 2
MaxTime == 9
Generations == 1..2

Init ==
  /\ phase = "idle"
  /\ gen = 1
  /\ now = 0
  /\ started = 0
  /\ mark = 0
  /\ pending = 0
  /\ wire = <<>>
  /\ sent = 0
  /\ ended = FALSE

Open ==
  /\ phase = "idle"
  /\ phase' = "initial"
  /\ started' = now
  /\ mark' = now
  /\ pending' = 0
  /\ wire' = <<>>
  /\ sent' = 0
  /\ ended' = FALSE
  /\ UNCHANGED <<gen, now>>

Advance ==
  /\ now < MaxTime
  /\ now' \in (now + 1)..MaxTime
  /\ UNCHANGED <<phase, gen, started, mark, pending, wire, sent, ended>>

Tick(ref) ==
  LET due == (now - mark) \div Period
      elapsed == IF Fault = "tooEarly" /\ due = 0 THEN 1 ELSE due
  IN /\ phase \in {"initial", "live"}
     /\ (ref = gen \/ Fault = "stale")
     /\ ~ended
     /\ elapsed > 0
     /\ pending' = IF pending + elapsed <= Capacity THEN pending + elapsed ELSE Capacity
     /\ ended' = (pending + elapsed > Capacity)
     /\ mark' = mark + due * Period
     /\ UNCHANGED <<phase, gen, now, started, wire, sent>>

Initial ==
  /\ phase = "initial"
  /\ phase' = "live"
  /\ wire' = Append(wire, <<"put", gen>>)
  /\ UNCHANGED <<gen, now, started, mark, pending, sent, ended>>

Keepalive(ref) ==
  /\ (phase = "live" \/ (phase = "initial" /\ Fault = "overtake"))
  /\ pending > 0
  /\ (ref = gen \/ Fault = "stale")
  /\ wire' = Append(wire, <<"keep", ref>>)
  /\ sent' = sent + 1
  /\ pending' = pending - 1
  /\ UNCHANGED <<phase, gen, now, started, mark, ended>>

Finish ==
  /\ phase = "live"
  /\ ended
  /\ pending = 0
  /\ phase' = "closed"
  /\ wire' = Append(wire, <<"end", gen>>)
  /\ UNCHANGED <<gen, now, started, mark, pending, sent, ended>>

Close ==
  /\ phase \in {"idle", "initial", "live"}
  /\ phase' = "closed"
  /\ pending' = 0
  /\ UNCHANGED <<gen, now, started, mark, wire, sent, ended>>

Reuse ==
  /\ phase = "closed"
  /\ gen = 1
  /\ gen' = 2
  /\ phase' = "idle"
  /\ wire' = <<>>
  /\ sent' = 0
  /\ UNCHANGED <<now, started, mark, pending, ended>>

Next ==
  \/ Open
  \/ Advance
  \/ \E ref \in Generations : Tick(ref) \/ Keepalive(ref)
  \/ Initial
  \/ Finish
  \/ Close
  \/ Reuse
  \/ /\ phase = "closed"
     /\ gen = 2
     /\ UNCHANGED vars

DueOnly == sent <= (now - started) \div Period
FirstSnapshot == wire # <<>> => wire[1][1] = "put"
SameGeneration == \A i \in DOMAIN wire : wire[i][2] = gen
QueueLimit == pending \in 0..Capacity
ClosingOrder ==
  \A i \in DOMAIN wire : (wire[i][1] = "end") => (phase = "closed" /\ pending = 0 /\ i = Len(wire))
=============================================================================
