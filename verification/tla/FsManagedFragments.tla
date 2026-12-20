--------------------- MODULE FsManagedFragments ---------------------
EXTENDS Naturals, Sequences

(* A FULL record or a sequence FIRST MIDDLE* LAST represents one document.
   Validate the order before applying the optional document limit. *)
CONSTANT MaxSteps
VARIABLES pieces, opened, emitted, limit, verdict
vars == <<pieces, opened, emitted, limit, verdict>>

Init == /\ pieces = <<>>
        /\ opened = FALSE
        /\ emitted = 0
        /\ limit \in {0, 1, MaxSteps}
        /\ verdict = "reading"

Fragment(k) ==
    LET starts == k \in {1, 2}
        ends == k \in {1, 4}
        result == IF starts = opened THEN "order"
                  ELSE IF starts /\ emitted >= limit THEN "limit" ELSE "reading"
    IN /\ verdict = "reading" /\ Len(pieces) < MaxSteps
       /\ pieces' = Append(pieces, k)
       /\ verdict' = result
       /\ emitted' = IF result = "reading" /\ ends THEN emitted + 1 ELSE emitted
       /\ opened' = IF result = "reading" THEN ~ends ELSE opened
       /\ UNCHANGED limit

End == /\ verdict = "reading"
       /\ verdict' = IF opened THEN "truncated" ELSE "complete"
       /\ UNCHANGED <<pieces, opened, emitted, limit>>

Next == \/ \E k \in 1..4 : Fragment(k)
        \/ End
        \/ /\ verdict # "reading" /\ UNCHANGED vars

(* A second interpretation tracks unclosed FIRST records and the number of
   complete documents independently of the decoder's Boolean transition. *)
RECURSIVE Tally(_)
Tally(xs) == IF xs = <<>> THEN [pending |-> 0, count |-> 0, status |-> "reading"]
             ELSE LET n == Len(xs)
                      k == xs[n]
                      prev == Tally(SubSeq(xs, 1, n - 1))
                      p == prev.pending
                      c == prev.count
                      invalid == IF p = 0 THEN k \in {3, 4} ELSE k \in {1, 2}
                  IN IF invalid THEN [prev EXCEPT !.status = "order"]
                     ELSE IF p = 0 /\ c = limit THEN [prev EXCEPT !.status = "limit"]
                     ELSE [pending |-> CASE k = 2 -> p + 1 [] k = 4 -> p - 1 [] OTHER -> p,
                           count |-> IF k = 1 \/ k = 4 THEN c + 1 ELSE c,
                           status |-> "reading"]

Safe == LET t == Tally(pieces)
        IN /\ t.count = emitted /\ emitted <= limit
           /\ t.pending \in {0, 1} /\ (t.pending = 1 <=> opened)
           /\ emitted + t.pending <= limit
           /\ IF verdict \in {"complete", "truncated"}
              THEN t.status = "reading" /\ (verdict = "complete" <=> t.pending = 0)
              ELSE verdict = t.status
======================================================================
