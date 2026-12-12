----------------------- MODULE RtdbSseFilteredAnonymous -----------------------
EXTENDS Naturals, Sequences

CONSTANT Fault
VARIABLES phase, query, pending, allowed, cause, delivered

Queries == {"firstTwo", "lastTwo", "plain"}
Views == Queries \ {"plain"}
Methods == {"set", "patch", "rules"}
Capacity == 2

Init ==
  /\ phase = "http" /\ query = "none" /\ pending = <<>>
  /\ allowed = TRUE /\ cause = "none" /\ delivered = "none"

Open(q, rules) ==
  /\ phase = "http" /\ q \in Views /\ q \in rules
  /\ phase' = "live" /\ query' = q /\ pending' = <<"initial">>
  /\ allowed' = TRUE /\ cause' = "none" /\ delivered' = "none"

Frame(method, overlaps, changed, relative) ==
  IF method = "rules" \/ ~overlaps \/ ~changed
  THEN "none"
  ELSE IF relative /\ (method = "set" \/ Fault = "relativePatch") THEN "relative" ELSE "whole"

Commit(rules, method, overlaps, changed, relative) ==
  LET judgedQuery == IF Fault = "forgetQuery" THEN "plain" ELSE query
      authorized == judgedQuery \in rules
      frame == Frame(method, overlaps, changed, relative)
      nextFrame == IF ~authorized /\ Fault # "deliverRevoked" THEN "cancel" ELSE frame
      hasRoom == Len(pending) < Capacity
  IN /\ phase = "live"
     /\ allowed' = (query \in rules) /\ cause' = method
     /\ delivered' = IF hasRoom THEN nextFrame ELSE "none"
     /\ pending' = IF delivered' = "none" THEN pending ELSE Append(pending, delivered')
     /\ phase' = IF ~authorized \/ (nextFrame # "none" /\ ~hasRoom) THEN "draining" ELSE phase
     /\ query' = IF phase' = "live" THEN query ELSE "none"

Send ==
  /\ phase \in {"live", "draining"} /\ Len(pending) > 0
  /\ pending' = Tail(pending)
  /\ UNCHANGED <<phase, query, allowed, cause, delivered>>

End ==
  /\ phase = "draining" /\ pending = <<>>
  /\ phase' = "http"
  /\ UNCHANGED <<query, pending, allowed, cause, delivered>>

Next ==
  \/ \E q \in Views, rules \in SUBSET Queries: Open(q, rules)
  \/ \E overlaps, changed, relative \in BOOLEAN, rules \in SUBSET Queries, method \in Methods:
       Commit(rules, method, overlaps, changed, relative)
  \/ Send
  \/ End

ExactOwnership == (phase = "live") = (query \in Views)
AuthorizedDelivery == delivered \in {"relative", "whole"} => allowed
CancelRequiresDenial == delivered = "cancel" => ~allowed
RevokedDetached == phase = "live" => allowed
PatchWhole == cause = "patch" => delivered # "relative"
BoundedQueue == Len(pending) <= Capacity
CancelLast == \A i \in 1..Len(pending): pending[i] = "cancel" => i = Len(pending) /\ phase = "draining"
=============================================================================
