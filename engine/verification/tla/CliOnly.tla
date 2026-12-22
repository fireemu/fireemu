---------------------------- MODULE CliOnly ----------------------------
EXTENDS Naturals, Sequences
CONSTANT PublishPartial
VARIABLES tokens, pos, pending, published, error, done
vars == <<tokens, pos, pending, published, error, done>>

Products == {"auth", "functions"}
Values == Products \cup {"empty", "unknown", "badQualifier"}
Invalid == Values \ (Products \cup {"empty"})

Init ==
  /\ tokens \in [1..3 -> Values]
  /\ pos = 1
  /\ pending = {}
  /\ published = {}
  /\ error = 0
  /\ done = FALSE

Consume ==
  /\ pos <= Len(tokens)
  /\ error = 0
  /\ UNCHANGED <<tokens, done>>
  /\ IF tokens[pos] \in Invalid
        THEN /\ error' = pos
             /\ published' = IF PublishPartial THEN pending ELSE {}
             /\ pending' = {}
             /\ UNCHANGED pos
        ELSE /\ pending' = pending \cup ({tokens[pos]} \cap Products)
             /\ pos' = pos + 1
             /\ UNCHANGED <<error, published>>

Finish ==
  /\ pos > Len(tokens)
  /\ done' = TRUE
  /\ published' = pending
  /\ UNCHANGED <<tokens, pos, pending, error>>

Next == Consume \/ Finish \/ (error # 0 /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

PublishOnlyComplete ==
  /\ ~done => published = {}
  /\ error # 0 => pending = {}

FirstFailure ==
  /\ \A i \in 1..(pos - 1) : tokens[i] \notin Invalid
  /\ error # 0 => (error = pos /\ tokens[error] \in Invalid)

ExactSelection ==
  /\ error = 0 => pending = {tokens[i] : i \in 1..(pos - 1)} \cap Products
  /\ done => (pos > Len(tokens) /\ error = 0 /\ published = pending)
=============================================================================
