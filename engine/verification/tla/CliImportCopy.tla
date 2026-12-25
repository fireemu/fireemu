-------------------- MODULE CliImportCopy --------------------
EXTENDS Naturals
VARIABLES phase, expected, limit, remaining, copied, delivered, identity, trusted
vars == <<phase, expected, limit, remaining, copied, delivered, identity, trusted>>

Init == /\ phase = "read"
        /\ limit \in 0..4
        /\ expected \in 0..limit
        /\ remaining = limit
        /\ copied = 0
        /\ delivered = 0
        /\ identity \in BOOLEAN
        /\ trusted \in BOOLEAN

Read == /\ phase = "read"
        /\ \E n \in 1..4 :
             IF n > remaining
             THEN /\ phase' = "failed" /\ UNCHANGED <<remaining, copied>>
             ELSE /\ phase' = "write" /\ remaining' = remaining - n /\ copied' = copied + n
        /\ UNCHANGED <<expected, limit, delivered, identity, trusted>>

Write == /\ phase = "write"
         /\ \E n \in 1..(copied - delivered) :
             /\ delivered' = delivered + n
             /\ phase' = IF delivered' = copied THEN "read" ELSE "write"
         /\ UNCHANGED <<expected, limit, remaining, copied, identity, trusted>>

EndOfFile == /\ phase = "read"
             /\ phase' = IF copied = expected THEN "check" ELSE "failed"
             /\ UNCHANGED <<expected, limit, remaining, copied, delivered, identity, trusted>>

Fail == /\ phase \in {"read", "write", "check"}
        /\ phase' = "failed"
        /\ UNCHANGED <<expected, limit, remaining, copied, delivered, identity, trusted>>

Change == /\ phase \in {"read", "write", "check"}
          /\ \/ identity' = FALSE /\ UNCHANGED trusted
             \/ trusted' = FALSE /\ UNCHANGED identity
          /\ UNCHANGED <<phase, expected, limit, remaining, copied, delivered>>

Publish == /\ phase = "check"
           /\ phase' = IF identity /\ trusted THEN "published" ELSE "failed"
           /\ UNCHANGED <<expected, limit, remaining, copied, delivered, identity, trusted>>

Retry == /\ phase \in {"read", "write", "published", "failed"} /\ UNCHANGED vars

Next == Read \/ Write \/ EndOfFile \/ Fail \/ Change \/ Publish \/ Retry
Spec == Init /\ [][Next]_vars
Accounting == /\ delivered <= copied /\ copied + remaining = limit
              /\ phase = "read" => delivered = copied
Complete == phase = "published" => (identity /\ trusted /\ copied = expected /\ delivered = expected)
=============================================================
