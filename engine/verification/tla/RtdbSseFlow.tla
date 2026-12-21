------------------------------ MODULE RtdbSseFlow ------------------------------
EXTENDS Naturals, Integers, Sequences

CONSTANT Fault
VARIABLES connections, retained

vars == <<connections, retained>>
Clients == 1..2
Budget == 3
Reset == [phase |-> "waiting", cap |-> 0, owned |-> FALSE,
          expected |-> <<>>, queued |-> <<>>, sent |-> <<>>, copied |-> 0]
Init ==
  /\ connections = [i \in Clients |-> Reset]
  /\ retained = 0

Initial(chunked) == IF chunked THEN <<"head", "size", "first", "last", "crlf">> ELSE <<"head", "first", "last">>
FrameHead(chunked) == IF chunked THEN <<"head", "size">> ELSE <<"head">>

Admit(i, cap, chunked) ==
  /\ connections[i].phase = "waiting"
  /\ retained + cap <= Budget \/ Fault = "overbook"
  /\ connections' = [connections EXCEPT ![i] =
       [Reset EXCEPT !.phase = "streaming", !.cap = cap, !.owned = TRUE,
                     !.expected = Initial(chunked), !.queued = FrameHead(chunked), !.copied = Len(FrameHead(chunked))]]
  /\ retained' = retained + cap

Refuse(i, cap) ==
  /\ connections[i].phase = "waiting"
  /\ retained + cap > Budget
  /\ connections' = [connections EXCEPT ![i] = [Reset EXCEPT !.phase = "closed"]]
  /\ UNCHANGED retained

Copy(i) ==
  LET s == connections[i]
      last == s.copied + 1 = Len(s.expected) \/
              (s.copied + 2 = Len(s.expected) /\ s.expected[Len(s.expected)] = "crlf")
      end == IF last THEN Len(s.expected) ELSE s.copied + 1
      piece == SubSeq(s.expected, s.copied + 1, end)
  IN /\ s.owned
     /\ s.queued = <<>>
     /\ s.copied < Len(s.expected)
     /\ connections' = [connections EXCEPT ![i].owned = ~last, ![i].copied = end,
          ![i].queued = IF last /\ Fault = "missingTail" THEN <<"last">> ELSE piece]
     /\ retained' = IF last THEN retained - s.cap ELSE retained

Send(i) ==
  LET s == connections[i]
  IN /\ s.queued # <<>>
     /\ connections' = [connections EXCEPT ![i].queued = Tail(s.queued),
                                           ![i].sent = Append(s.sent, Head(s.queued))]
     /\ UNCHANGED retained

Follow(i) ==
  LET s == connections[i]
  IN /\ s.phase = "streaming"
     /\ (~s.owned \/ Fault = "interleave")
     /\ connections' = [connections EXCEPT ![i].phase = "finishing", ![i].queued = Append(s.queued, "next")]
     /\ UNCHANGED retained

Close(i) ==
  LET s == connections[i]
  IN /\ s.phase # "closed"
     /\ retained' = IF s.owned \/ (Fault = "doubleRelease" /\ s.cap > 0) THEN retained - s.cap ELSE retained
     /\ connections' = [connections EXCEPT ![i].phase = "closed", ![i].owned = FALSE, ![i].queued = <<>>]

Next ==
  \/ \E i \in Clients :
       \/ \E cap \in 1..2, chunked \in BOOLEAN : Admit(i, cap, chunked)
       \/ \E cap \in 1..2 : Refuse(i, cap)
       \/ Copy(i)
       \/ Send(i)
       \/ Close(i)
       \/ Follow(i)
  \/ /\ \A i \in Clients : connections[i].phase = "closed"
     /\ UNCHANGED vars

Capacity == retained <= Budget
Ownership ==
  retained = (IF connections[1].owned THEN connections[1].cap ELSE 0) +
             (IF connections[2].owned THEN connections[2].cap ELSE 0)
FrameOrder ==
  \A i \in Clients :
    LET s == connections[i]
        wire == s.sent \o s.queued
        frame == IF s.phase = "finishing" \/ Len(s.sent) > Len(s.expected)
                 THEN Append(s.expected, "next") ELSE s.expected
    IN wire = SubSeq(frame, 1, Len(wire))
Complete ==
  \A i \in Clients :
    LET s == connections[i]
    IN (s.phase = "streaming" /\ ~s.owned) => s.sent \o s.queued = s.expected
=============================================================================
