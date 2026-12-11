----------------------------- MODULE OidcGeneration -----------------------------
EXTENDS Naturals

CONSTANTS AllowStaleFinish, ReleaseByKey
VARIABLES gen, reservations, next, request, last

Scopes == {"daemon", "named"}
Empty == [scope |-> "daemon", generation |-> 0, ticket |-> 0, active |-> FALSE]
Idle == [published |-> FALSE, current |-> TRUE, otherBefore |-> 0, otherAfter |-> 0]

Init ==
  /\ gen = [s \in Scopes |-> 0]
  /\ reservations = [s \in Scopes |-> 0]
  /\ next = 1
  /\ request = Empty
  /\ last = Idle

Start(s, reserve) ==
  /\ ~request.active
  /\ reserve => reservations[s] = 0 /\ next <= 3
  /\ request' = [scope |-> s, generation |-> gen[s], ticket |-> IF reserve THEN next ELSE 0, active |-> TRUE]
  /\ reservations' = IF reserve THEN [reservations EXCEPT ![s] = next] ELSE reservations
  /\ next' = IF reserve THEN next + 1 ELSE next
  /\ UNCHANGED <<gen, last>>

Clear(s) ==
  /\ gen[s] < 2
  /\ gen' = [gen EXCEPT ![s] = @ + 1]
  /\ reservations' = [reservations EXCEPT ![s] = 0]
  /\ UNCHANGED <<next, request, last>>

Expire(s) ==
  /\ reservations[s] # 0
  /\ reservations' = [reservations EXCEPT ![s] = 0]
  /\ UNCHANGED <<gen, next, request, last>>

ReserveLater(s) ==
  /\ reservations[s] = 0
  /\ next <= 3
  /\ reservations' = [reservations EXCEPT ![s] = next]
  /\ next' = next + 1
  /\ UNCHANGED <<gen, request, last>>

Finish(success) ==
  /\ request.active
  /\ LET s == request.scope
         current == request.generation = gen[s]
         used == reservations[s]
         release == request.ticket # 0 /\ (~success \/ ~current)
         drop == release /\ (ReleaseByKey \/ request.ticket = used)
     IN
       /\ last' = [published |-> success /\ (current \/ AllowStaleFinish), current |-> current,
                   otherBefore |-> IF release /\ request.ticket # used THEN used ELSE 0,
                   otherAfter |-> IF release /\ request.ticket # used /\ ~drop THEN used ELSE 0]
       /\ reservations' = IF drop THEN [reservations EXCEPT ![s] = 0] ELSE reservations
  /\ request' = Empty
  /\ UNCHANGED <<gen, next>>

Next ==
  \/ \E s \in Scopes: Clear(s) \/ Expire(s) \/ ReserveLater(s) \/ (\E reserve \in BOOLEAN: Start(s, reserve))
  \/ \E success \in BOOLEAN: Finish(success)
  \/ UNCHANGED <<gen, reservations, next, request, last>>

CurrentPublication == last.published => last.current
ExactRelease == last.otherBefore = last.otherAfter

=============================================================================
