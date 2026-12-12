-------------------------- MODULE FunctionsPublishIds --------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Refused
VARIABLES step, initial, position, count, issued
vars == <<step, initial, position, count, issued>>
Span == 10
Init == /\ step \in {1,3,7,9} /\ initial \in 0..(Span-1)
        /\ position = initial /\ count = 0 /\ issued = {}
Publish(n, ok) ==
  /\ count < Span
  /\ n \in 1..2
  /\ position' = IF ok \/ Refused THEN (position + n * step) % Span ELSE position
  /\ count' = IF ok THEN count+n ELSE count
  /\ issued' = IF ok THEN issued \cup {Span+1+((position+i*step)%Span) : i \in 1..n} ELSE issued
  /\ UNCHANGED <<initial, step>>
Next == (\E n \in 1..2, ok \in BOOLEAN : Publish(n, ok)) \/ (count >= Span /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Position == position = (initial + count * step) % Span
Separate == issued \subseteq (Span+1)..(2*Span)
Unique == Cardinality(issued) = (IF count <= Span THEN count ELSE Span)
=============================================================================
