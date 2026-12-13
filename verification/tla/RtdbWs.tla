---- MODULE RtdbWs ----
EXTENDS Naturals
VARIABLES closing, open, allowed, listening, pending, applied, remaining
vars == <<closing, open, allowed, listening, pending, applied, remaining>>
Init == /\ closing = 0 /\ open = TRUE /\ allowed = TRUE /\ listening = FALSE /\ pending = FALSE /\ applied = 0 /\ remaining = 0
Finish == /\ closing' = 0 /\ open' = FALSE /\ pending' = FALSE /\ listening' = FALSE /\ remaining' = 0
          /\ applied' = (IF pending /\ allowed THEN applied + 1 ELSE applied) /\ UNCHANGED allowed
Traffic ==
          \/ /\ remaining = 0 /\ remaining' \in 1..2 /\ UNCHANGED <<open, allowed, listening, pending, applied>>
          \/ /\ remaining > 0 /\ remaining' = remaining - 1 /\ UNCHANGED <<open, allowed, listening, pending, applied>>
          \/ /\ remaining = 0 /\ listening' \in {FALSE, allowed} /\ UNCHANGED <<open, allowed, pending, applied, remaining>>
          \/ /\ remaining = 0 /\ pending' \in {FALSE, allowed} /\ UNCHANGED <<open, allowed, listening, applied, remaining>>
          \/ /\ allowed' = ~allowed /\ listening' = FALSE /\ UNCHANGED <<open, pending, applied, remaining>>
Next == IF ~open THEN UNCHANGED vars
        ELSE IF closing > 0 THEN
          \/ Finish
          \/ /\ closing > 1 /\ closing' = closing - 1 /\ UNCHANGED <<open, allowed, listening, pending, applied, remaining>>
        ELSE
          \/ Finish
          \/ /\ closing' = 2 /\ UNCHANGED <<open, allowed, listening, pending, applied, remaining>>
          \/ /\ Traffic /\ UNCHANGED closing
Safe == /\ closing \in 0..2 /\ (closing > 0 => open)
        /\ listening => (open /\ allowed)
        /\ ~open => (~pending /\ remaining = 0)
        /\ applied \in 0..1
        /\ applied = 1 => (~open /\ allowed)
====
