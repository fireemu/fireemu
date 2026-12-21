------------------------- MODULE FsHttpBodyDrain -------------------------
EXTENDS Naturals
VARIABLES phase, received, total, continued, expect, commit, reply
vars == <<phase, received, total, continued, expect, commit, reply>>
Limit == 2
Cap == 4
Init == /\ phase = "head" /\ received = 0 /\ total = 0 /\ continued = FALSE /\ expect = FALSE /\ commit = FALSE /\ reply = "none"
Head ==
  /\ phase = "head"
  /\ \E e \in BOOLEAN, c \in BOOLEAN, n \in (Limit+1)..(Cap+1):
       /\ expect' = e /\ commit' = c /\ total' = IF n > Cap THEN Cap ELSE n
       /\ phase' = "drain" /\ continued' = e
       /\ UNCHANGED <<received, reply>>
Read ==
  /\ phase \in {"drain", "sent"} /\ received' = received + 1
  /\ phase' = (IF received + 1 = total THEN "done" ELSE IF received + 1 > Limit /\ ~commit THEN "sent" ELSE "drain")
  /\ reply' = (IF received + 1 > Limit /\ (~commit \/ received + 1 = total) THEN "large" ELSE reply)
  /\ UNCHANGED <<total, continued, expect, commit>>
Timeout ==
  /\ phase \in {"drain", "sent"} /\ phase' = "done"
  /\ reply' = (IF phase = "sent" THEN reply ELSE "timeout")
  /\ UNCHANGED <<received, total, continued, expect, commit>>
Failure ==
  /\ phase \in {"drain", "sent"} /\ phase' = "closed"
  /\ UNCHANGED <<received, total, continued, expect, commit, reply>>
Next == Head \/ Read \/ Timeout \/ Failure \/ (phase \in {"done", "closed"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
OnlyAfterLimit == reply = "large" => received > Limit
InterimOnlyExpected == continued => expect
SentRemainsOpen == phase = "sent" => reply = "large" /\ received < total
OneOutcome == phase = "done" => reply \in {"large", "timeout"}
=============================================================================
