---- MODULE RtdbLp ----
EXTENDS Naturals
VARIABLES live, held, next, delivered, applied, queued, pushed, sent, age
vars == <<live, held, next, delivered, applied, queued, pushed, sent, age>>
Init == /\ live = TRUE /\ held = FALSE /\ next = 1 /\ delivered = 0 /\ applied = 0
        /\ queued = 0 /\ pushed = 0 /\ sent = 0 /\ age = 0
Poll == /\ next <= 3 /\ age' = 0 /\ held' = (queued = 0)
        /\ next' = next + (IF held \/ queued > 0 THEN 1 ELSE 0)
        /\ delivered' = delivered + (IF held THEN 1 ELSE IF queued > 0 THEN 1 ELSE 0)
        /\ sent' = sent + queued /\ queued' = 0 /\ UNCHANGED <<live, applied, pushed>>
Cancel == /\ held /\ held' = FALSE
          /\ UNCHANGED <<live, next, delivered, applied, queued, pushed, sent, age>>
Push == /\ pushed < 3 /\ pushed' = pushed + 1 /\ held' = FALSE
        /\ queued' = (IF held THEN 0 ELSE queued + 1)
        /\ sent' = sent + (IF held THEN 1 ELSE 0)
        /\ next' = next + (IF held THEN 1 ELSE 0)
        /\ delivered' = delivered + (IF held THEN 1 ELSE 0)
        /\ UNCHANGED <<live, age, applied>>
FailedPush == /\ held /\ pushed < 3 /\ held' = FALSE
              /\ pushed' = pushed + 1 /\ queued' = queued + 1
              /\ UNCHANGED <<live, next, delivered, applied, sent, age>>
Tick == /\ age < 2 /\ age' = age + 1
        /\ UNCHANGED <<live, held, next, delivered, applied, queued, pushed, sent>>
Close == /\ live' = FALSE /\ held' = FALSE /\ applied' = applied + 1 /\ queued' = 0
         /\ UNCHANGED <<next, delivered, pushed, sent, age>>
Expired == IF held THEN age >= 1 ELSE age >= 2
Next == \/ live /\ (Close \/ (~Expired /\ (Poll \/ Cancel \/ FailedPush \/ Push \/ Tick)))
        \/ ~live /\ UNCHANGED vars
Safe == /\ next = delivered + 1 /\ applied <= 1 /\ (held => queued = 0)
        /\ (live => pushed = sent + queued)
        /\ (~live => (~held /\ applied = 1 /\ queued = 0))
====
