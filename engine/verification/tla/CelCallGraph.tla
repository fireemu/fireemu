------------------------------ MODULE CelCallGraph ------------------------------
EXTENDS Naturals, Sequences, FiniteSets

\* Explore every directed graph on three declarations. Arrays and stack positions here start at one.
N == 3
V == 1..N
None == N + 1
Least(s) == CHOOSE i \in s : \A j \in s : i <= j
Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b

VARIABLES edges, frames, pending, color, memo, subject
vars == <<edges, frames, pending, color, memo, subject>>
Unseen == {i \in V : color[i] = 0}
Active == {i \in V : color[i] = 1}
Members(s) == {s[i] : i \in 1..Len(s)}

Init ==
  /\ edges \in SUBSET (V \X V)
  /\ frames = <<>> /\ pending = <<>>
  /\ color = [i \in V |-> 0] /\ memo = [i \in V |-> 0]
  /\ subject = None

Push(u) ==
  /\ LET at == Len(pending) + 1 IN
     /\ frames' = Append(frames, [node |-> u, base |-> at, next |-> 1, low |-> at, best |-> 1])
     /\ pending' = Append(pending, u)
     /\ color' = [color EXCEPT ![u] = 1]
     /\ memo' = [memo EXCEPT ![u] = at]
  /\ UNCHANGED <<edges, subject>>

Scan(f) ==
  LET v == f.next
      linked == <<f.node, v>> \in edges IN
  IF linked /\ color[v] = 0 THEN Push(v)
  ELSE /\ frames' = [frames EXCEPT ![Len(frames)] = [f EXCEPT
             !.next = v + 1,
             !.low = IF linked /\ color[v] = 1 THEN Min(@, memo[v]) ELSE @,
             !.best = IF linked /\ color[v] = 2 THEN Max(@, 1 + memo[v]) ELSE @]]
       /\ UNCHANGED <<edges, pending, color, memo, subject>>

Return(f) ==
  /\ frames' = SubSeq(frames, 1, Len(frames) - 1)
  /\ UNCHANGED edges
  /\ IF f.low < f.base
        THEN /\ memo' = [memo EXCEPT ![f.node] = f.low]
             /\ UNCHANGED <<color, pending, subject>>
        ELSE LET group == Members(SubSeq(pending, f.base, Len(pending)))
                 cyclic == Cardinality(group) > 1 \/ <<f.node, f.node>> \in edges IN
             /\ pending' = SubSeq(pending, 1, f.base - 1)
             /\ color' = [i \in V |-> IF i \in group THEN 2 ELSE color[i]]
             /\ memo' = [i \in V |-> IF i \in group THEN f.best ELSE memo[i]]
             /\ subject' = IF cyclic THEN Min(subject, Least(group)) ELSE subject

Finished == Len(frames) = 0 /\ (Unseen = {} \/ subject = 1)
Next ==
  IF Finished THEN UNCHANGED vars
  ELSE IF Len(frames) = 0 THEN Push(Least(Unseen))
  ELSE LET f == frames[Len(frames)] IN IF f.next <= N THEN Scan(f) ELSE Return(f)

\* Independent oracle enumerating walks of a fixed positive length, with no stack or discovery order.
RECURSIVE Walks(_, _)
Walks(i, length) ==
  IF length = 0 THEN {i}
  ELSE {k \in V : \E j \in Walks(i, length - 1) : <<j, k>> \in edges}
Cyclic == {i \in V : \E length \in 1..N : i \in Walks(i, length)}
Stacks ==
  /\ Len(pending) <= N /\ Active = Members(pending)
  /\ Cardinality(Active) = Len(pending) /\ Len(frames) <= Len(pending)
  /\ \A k \in 1..Len(frames) : LET f == frames[k] IN
       /\ f.base \in 1..Len(pending) /\ f.low \in 1..f.base /\ pending[f.base] = f.node
Diagnostic == Finished => pending = <<>> /\ subject = Least(Cyclic \cup {None})
Depth == (Finished /\ Cyclic = {}) =>
  (\A i \in V : memo[i] \in V /\ Walks(i, memo[i]) = {} /\ Walks(i, memo[i] - 1) # {})
=================================================================================
