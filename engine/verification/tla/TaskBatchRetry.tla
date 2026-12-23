------------------------- MODULE TaskBatchRetry -------------------------
\* tasks:batchCreate with a requestId. The server runs a batch and keeps its operation before it answers, the answer can be
\* lost, and the client sends the request again. A ring of `Slots` operations forgets the oldest one.
EXTENDS Naturals, Sequences
CONSTANTS Requests, Slots, Sends, Defect
VARIABLES kept, runs, answers, sent, evicted
vars == <<kept, runs, answers, sent, evicted>>

Known(r) == \E i \in DOMAIN kept : kept[i].request = r
Stored(r) == kept[CHOOSE i \in DOMAIN kept : kept[i].request = r].run

Init ==
    /\ kept = <<>>
    /\ runs = [r \in Requests |-> 0]
    /\ answers = [r \in Requests |-> {}]
    /\ sent = 0
    /\ evicted = {}

\* `delivered` is FALSE when the connection drops after the batch has run.
Send(r, delivered) ==
    /\ sent < Sends
    /\ sent' = sent + 1
    /\ IF Known(r) /\ Defect # "rerun"
       THEN /\ answers' = [answers EXCEPT ![r] = IF delivered THEN @ \cup {Stored(r)} ELSE @]
            /\ UNCHANGED <<kept, runs, evicted>>
       ELSE LET run == runs[r] + 1
                full == Len(kept) = Slots
                keeps == Defect # "lateKeep" \/ delivered
            IN /\ runs' = [runs EXCEPT ![r] = run]
               /\ answers' = [answers EXCEPT ![r] = IF delivered THEN @ \cup {run} ELSE @]
               /\ kept' = IF keeps THEN Append(IF full THEN Tail(kept) ELSE kept, [request |-> r, run |-> run]) ELSE kept
               /\ evicted' = IF keeps /\ full THEN evicted \cup {Head(kept).request} ELSE evicted

Next == \E r \in Requests, delivered \in BOOLEAN : Send(r, delivered)
Spec == Init /\ [][Next]_vars

Bounded == Len(kept) <= Slots
\* While its operation has not made room for newer ones, a request runs once and has one answer.
Once == \A r \in Requests \ evicted : runs[r] <= 1 /\ answers[r] \subseteq {1}
=============================================================================
