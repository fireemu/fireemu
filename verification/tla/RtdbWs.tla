---- MODULE RtdbWs ----
EXTENDS Naturals
VARIABLES open, allowed, listening, pending, applied, remaining
vars == <<open, allowed, listening, pending, applied, remaining>>
Init == /\ open = TRUE /\ allowed = TRUE /\ listening = FALSE /\ pending = FALSE /\ applied = 0 /\ remaining = 0
Next == IF open THEN
          \/ /\ remaining = 0 /\ remaining' \in 1..2 /\ UNCHANGED <<open, allowed, listening, pending, applied>>
          \/ /\ remaining > 0 /\ remaining' = remaining - 1 /\ UNCHANGED <<open, allowed, listening, pending, applied>>
          \/ /\ remaining = 0 /\ listening' \in {FALSE, allowed} /\ UNCHANGED <<open, allowed, pending, applied, remaining>>
          \/ /\ remaining = 0 /\ pending' \in {FALSE, allowed} /\ UNCHANGED <<open, allowed, listening, applied, remaining>>
          \/ /\ allowed' = ~allowed /\ listening' = FALSE /\ UNCHANGED <<open, pending, applied, remaining>>
          \/ /\ open' = FALSE /\ pending' = FALSE /\ listening' = FALSE /\ remaining' = 0
             /\ applied' = (IF pending /\ allowed THEN applied + 1 ELSE applied) /\ UNCHANGED allowed
        ELSE UNCHANGED vars
Safe == /\ listening => (open /\ allowed)
        /\ ~open => (~pending /\ remaining = 0)
        /\ applied \in 0..1
        /\ applied = 1 => (~open /\ allowed)
====
