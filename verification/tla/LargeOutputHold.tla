------------------------- MODULE LargeOutputHold -------------------------
(* One HTTP/1 connection whose answers may exceed the queue limit. A large answer is queued alone; the requests behind *)
(* it wait in the buffer until it is out. The end of the client's input closes the connection only after them. *)
EXTENDS Naturals

CONSTANTS Requests, PileUp, ForgetInput, CloseAtEof
VARIABLES asked, coming, buffered, queued, larges, sent, eof, closed
vars == <<asked, coming, buffered, queued, larges, sent, eof, closed>>

Init == /\ asked \in 1..Requests /\ coming = asked /\ buffered = 0 /\ queued = 0 /\ larges = 0 /\ sent = 0 /\ eof = FALSE /\ closed = FALSE

Receive == /\ ~closed /\ coming > 0
           /\ \E n \in 1..coming : coming' = coming - n /\ buffered' = buffered + n
           /\ UNCHANGED <<asked, queued, larges, sent, eof, closed>>

(* A client may end its sending side at any time after its last request. *)
End == /\ ~closed /\ coming = 0 /\ ~eof /\ eof' = TRUE
       /\ UNCHANGED <<asked, coming, buffered, queued, larges, sent, closed>>

Answer == /\ ~closed /\ buffered > 0 /\ (larges = 0 \/ PileUp)
          /\ buffered' = buffered - 1 /\ queued' = queued + 1
          /\ \E large \in 0..1 : larges' = larges + large
          /\ UNCHANGED <<asked, coming, sent, eof, closed>>

(* The client has read everything queued. Dropping the buffer loses the requests that waited. *)
Drain == /\ ~closed /\ queued > 0
         /\ sent' = sent + queued /\ queued' = 0 /\ larges' = 0
         /\ buffered' = IF ForgetInput /\ larges > 0 THEN 0 ELSE buffered
         /\ closed' = (CloseAtEof /\ eof)
         /\ UNCHANGED <<asked, coming, eof>>

Close == /\ ~closed /\ eof /\ buffered = 0 /\ queued = 0 /\ closed' = TRUE
         /\ UNCHANGED <<asked, coming, buffered, queued, larges, sent, eof>>

Next == Receive \/ End \/ Answer \/ Drain \/ Close \/ (closed /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Receive) /\ WF_vars(End) /\ WF_vars(Answer) /\ WF_vars(Drain) /\ WF_vars(Close)

(* Nothing is lost and nothing is answered twice. *)
Kept == coming + buffered + queued + sent = asked
(* A client that does not read holds at most one large answer. *)
Bounded == larges <= 1
AllAnswered == closed => coming = 0 /\ buffered = 0 /\ queued = 0
Ends == <>closed
=============================================================================
