------------------------- MODULE MfaImportGeneratedId -------------------------
EXTENDS Naturals, FiniteSets, TLC
CONSTANT Limit
VARIABLES seq, staged, issued, pending, phase
vars == <<seq, staged, issued, pending, phase>>
Init == /\ seq = 0 /\ staged = 0 /\ issued = {} /\ pending = {}
        /\ phase = "idle"
Begin == /\ phase = "idle" /\ seq < Limit
         /\ staged' = seq /\ pending' = {} /\ phase' = "open"
         /\ UNCHANGED <<seq, issued>>
Generate == /\ phase = "open" /\ staged < Limit
            /\ pending' = pending \cup {staged} /\ staged' = staged + 1
            /\ UNCHANGED <<seq, issued, phase>>
Publish == /\ phase = "open"
           /\ seq' = staged /\ issued' = issued \cup pending
           /\ pending' = {} /\ phase' = "idle"
           /\ UNCHANGED staged
Rollback == /\ phase = "open"
            /\ staged' = seq /\ pending' = {} /\ phase' = "idle"
            /\ UNCHANGED <<seq, issued>>
Next == Begin \/ Generate \/ Publish \/ Rollback \/ (seq = Limit /\ phase = "idle" /\ UNCHANGED vars)
TypeOK == /\ seq \in 0..Limit /\ staged \in 0..Limit
          /\ issued \subseteq 0..(Limit - 1) /\ pending \subseteq 0..(Limit - 1)
Fresh == issued \cap pending = {}
Monotonic == \A id \in issued: id < seq
PendingRange == \A id \in pending: /\ seq <= id /\ id < staged
Spec == Init /\ [][Next]_vars
=============================================================================
