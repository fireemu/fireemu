---------------------------- MODULE UiProxyConnect ----------------------------

CONSTANT WaitForWritable
VARIABLES socket, relay, result
vars == <<socket, relay, result>>

Init ==
  /\ socket = "pending"
  /\ relay = "waiting"
  /\ result = "none"

FinishConnect ==
  /\ socket = "pending"
  /\ socket' \in {"connected", "refused"}
  /\ UNCHANGED <<relay, result>>

ObserveConnectError ==
  /\ relay = "waiting"
  /\ (~WaitForWritable \/ socket # "pending")
  /\ IF socket = "refused"
        THEN /\ relay' = "done"
             /\ result' = "refused"
        ELSE /\ relay' = "checked"
             /\ UNCHANGED result
  /\ UNCHANGED socket

WriteRequest ==
  /\ relay = "checked"
  /\ CASE socket = "pending" -> /\ relay' = "waiting"
                                 /\ UNCHANGED result
       [] socket = "refused" -> /\ relay' = "done"
                                 /\ result' = "write-error"
       [] socket = "connected" -> /\ relay' = "done"
                                   /\ result' \in {"sent", "write-error"}
  /\ UNCHANGED socket

Next ==
  \/ FinishConnect
  \/ ObserveConnectError
  \/ WriteRequest
  \/ (relay = "done" /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ socket \in {"pending", "connected", "refused"}
  /\ relay \in {"waiting", "checked", "done"}
  /\ result \in {"none", "refused", "sent", "write-error"}

RefusalClassified == (socket = "refused" /\ relay = "done") => result = "refused"
SentAfterConnect == result = "sent" => socket = "connected"

=============================================================================
