--------------------------- MODULE AuthEmailCase ---------------------------
EXTENDS Naturals

(* A width-changing uppercase spelling and its lowercase counterpart for each address.
   Index keys are abstract pairs of lowercase payload and byte length. *)
CONSTANTS Normalize, UseInputWidth
Ids == 1..2
Words == {"dotted", "kelvin"}
Spellings == Words \X BOOLEAN
Empty == <<"none", FALSE>>
Width(w, upper) == IF w = "dotted" THEN IF upper THEN 2 ELSE 3
                   ELSE IF upper THEN 3 ELSE 1
Canonical(s) == <<s[1], FALSE>>
Stored(s) == IF Normalize THEN Canonical(s) ELSE s
Key(s) == <<Stored(s), Width(s[1], IF UseInputWidth THEN s[2] ELSE Stored(s)[2])>>
Keys == Spellings \X (1..3)

VARIABLES records, owners, active, reference, referenceActive
Init ==
  /\ records = [i \in Ids |-> Empty]
  /\ owners = [k \in Keys |-> {}]
  /\ active = [k \in Keys |-> 0]
  /\ reference = [i \in Ids |-> "none"]
  /\ referenceActive = [w \in Words |-> 0]

(* Replacing a user first removes that owner and clears its previous active entry,
   even when another account still uses the address. *)
Change(i, s) ==
  LET adding == s # Empty
      matches(k) == adding /\ k = Key(s)
      old(k) == records[i] # Empty /\ k = Key(records[i])
  IN
  /\ adding \/ records[i] # Empty
  /\ records' = [records EXCEPT ![i] = IF adding THEN Stored(s) ELSE Empty]
  /\ owners' = [k \in Keys |-> IF matches(k) THEN owners[k] \cup {i}
                              ELSE IF old(k) THEN owners[k] \ {i} ELSE owners[k]]
  /\ active' = [k \in Keys |-> IF matches(k) THEN i ELSE IF old(k) THEN 0 ELSE active[k]]
  /\ reference' = [reference EXCEPT ![i] = IF adding THEN s[1] ELSE "none"]
  /\ referenceActive' = [w \in Words |-> IF adding /\ s[1] = w THEN i
                                         ELSE IF reference[i] = w THEN 0 ELSE referenceActive[w]]

Next == \E i \in Ids, s \in Spellings \cup {Empty} : Change(i, s)
StoredLower == \A i \in Ids : records[i] = <<reference[i], FALSE>>
Lookup == \A s \in Spellings :
  /\ owners[Key(s)] = {i \in Ids : reference[i] = s[1]}
  /\ active[Key(s)] = referenceActive[s[1]]
=============================================================================
