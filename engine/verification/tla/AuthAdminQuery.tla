---------------------------- MODULE AuthAdminQuery ----------------------------
EXTENDS Naturals, Sequences, FiniteSets

(* UID rank is independent of the other account fields. Limit zero represents a page that would hide every row. *)
CONSTANTS ApplyPaging, IgnoreExpression
VARIABLES users, before, query, status, count, rows

Ids == 1..3
NoQuery == [expr |-> FALSE, info |-> FALSE, desc |-> FALSE, zero |-> FALSE]
Init ==
  /\ users = {}
  /\ before = {}
  /\ query = NoQuery
  /\ status = 0
  /\ count = 0
  /\ rows = <<>>

Change(i) ==
  /\ users' = IF i \in users THEN users \ {i} ELSE users \cup {i}
  /\ status' = 0
  /\ UNCHANGED <<before, query, count, rows>>

Ask(q) ==
  LET reject == q.expr /\ ~IgnoreExpression
      ordered == IF q.desc THEN <<3, 2, 1>> ELSE <<1, 2, 3>>
      include(id) == id \in users
  IN
  /\ UNCHANGED users
  /\ before' = users
  /\ query' = q
  /\ status' = IF reject THEN 501 ELSE 200
  /\ count' = IF reject THEN 0 ELSE Cardinality(users)
  /\ rows' = IF reject \/ ~q.info \/ (ApplyPaging /\ q.zero) THEN <<>> ELSE SelectSeq(ordered, include)

Next ==
  \/ \E i \in Ids : Change(i)
  \/ \E q \in [expr: BOOLEAN, info: BOOLEAN, desc: BOOLEAN, zero: BOOLEAN] : Ask(q)

ReadOnly == status # 0 => users = before
Rejected == status # 0 => (status = 501) = query.expr
Complete ==
  /\ status = 501 => count = 0 /\ rows = <<>>
  /\ status = 200 =>
       /\ count = Cardinality(before)
       /\ Len(rows) = IF query.info THEN count ELSE 0
       /\ \A i \in 1..Len(rows) : rows[i] \in before
       /\ \A i \in 2..Len(rows) : IF query.desc THEN rows[i-1] > rows[i] ELSE rows[i-1] < rows[i]
=============================================================================
