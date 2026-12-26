---- MODULE StreamTokenUpdate ----
CONSTANT SkipRecheck, IgnoreExpiry, Append
VARIABLES allowed, expired, active, deliveredAfterRevoke, tokens, expected
stream == <<allowed, expired, active, deliveredAfterRevoke>>
vars == <<stream, tokens, expected>>

Init == /\ allowed = TRUE /\ expired = FALSE /\ active = TRUE /\ deliveredAfterRevoke = FALSE
        /\ tokens = {"old"} /\ expected = tokens

Revoke == /\ active /\ allowed /\ allowed' = FALSE
          /\ UNCHANGED <<expired, active, deliveredAfterRevoke, tokens, expected>>
Expire == /\ active /\ ~expired /\ expired' = TRUE
          /\ UNCHANGED <<allowed, active, deliveredAfterRevoke, tokens, expected>>
Notify == LET send == SkipRecheck \/ (allowed /\ (IgnoreExpiry \/ ~expired))
          IN /\ active
             /\ active' = send
             /\ deliveredAfterRevoke' = (deliveredAfterRevoke \/ (send /\ (~allowed \/ expired)))
             /\ UNCHANGED <<allowed, expired, tokens, expected>>
Patch == \E value \in {"omit", "clear", "replace"} :
         /\ expected' = CASE value = "omit" -> expected
                            [] value = "clear" -> {}
                            [] OTHER -> {"new"}
         /\ tokens' = IF Append THEN tokens \cup expected' ELSE expected'
         /\ UNCHANGED stream
Spec == Init /\ [][Revoke \/ Expire \/ Notify \/ Patch]_vars
Subscription == ~deliveredAfterRevoke
Revocation == tokens = expected
====
