--------------------------- MODULE CorsToml ---------------------------
EXTENDS Sequences, Naturals
CONSTANT Fault
Buckets == {"a", "b"}
VARIABLES history, groups
vars == <<history, groups>>
Init == history = <<>> /\ groups = [b \in Buckets |-> <<>>]
Add ==
  /\ Len(history) < 5
  /\ \E b \in Buckets :
       LET id == Len(history) + 1 IN
       /\ history' = Append(history, [bucket |-> b, row |-> id])
       /\ groups' = [groups EXCEPT ![b] = IF Fault THEN <<id>> ELSE Append(@, id)]
Done == Len(history) = 5 /\ UNCHANGED vars
Spec == Init /\ [][Add \/ Done]_vars
PreserveOrder == \A b \in Buckets :
   LET subset == SelectSeq(history, LAMBDA entry : entry.bucket = b)
   IN groups[b] = [i \in 1..Len(subset) |-> subset[i].row]
=======================================================================
