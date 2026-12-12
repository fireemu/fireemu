--------------------- MODULE FirestoreRestWriteShapes ---------------------
EXTENDS Naturals, Sequences, FiniteSets

Routes == {"commit", "batchWrite"}
RowKinds == {"valid", "conversion", "decode", "application"}
VARIABLES route, rows, phase, index, published, status

vars == <<route, rows, phase, index, published, status>>
RowNumbers == 1..Len(rows)
Failed(kind) == {i \in RowNumbers : rows[i] = kind}

Init ==
  /\ route \in Routes
  /\ rows \in UNION {[1..length -> RowKinds] : length \in 0..3}
  /\ phase = "convert"
  /\ index = 1
  /\ published = {}
  /\ status = "pending"

Validate(kind, next) ==
  /\ phase = (IF kind = "conversion" THEN "convert" ELSE "decode")
  /\ IF index > Len(rows)
     THEN /\ phase' = next
          /\ index' = 1
          /\ UNCHANGED status
     ELSE IF rows[index] = kind
          THEN /\ phase' = "done"
               /\ status' = kind
               /\ UNCHANGED index
          ELSE /\ index' = index + 1
               /\ UNCHANGED <<phase, status>>
  /\ UNCHANGED <<route, rows, published>>

Commit ==
  /\ phase = "apply"
  /\ route = "commit"
  /\ phase' = "done"
  /\ IF Failed("application") = {}
     THEN /\ status' = "ok"
          /\ published' = RowNumbers
     ELSE /\ status' = "application"
          /\ UNCHANGED published
  /\ UNCHANGED <<route, rows, index>>

BatchWrite ==
  /\ phase = "apply"
  /\ route = "batchWrite"
  /\ IF index > Len(rows)
     THEN /\ phase' = "done"
          /\ status' = "ok"
          /\ UNCHANGED <<index, published>>
     ELSE /\ index' = index + 1
          /\ published' = IF rows[index] = "application" THEN published ELSE published \cup {index}
          /\ UNCHANGED <<phase, status>>
  /\ UNCHANGED <<route, rows>>

Next ==
  \/ Validate("conversion", "decode")
  \/ Validate("decode", "apply")
  \/ Commit
  \/ BatchWrite
  \/ phase = "done" /\ UNCHANGED vars

Spec == Init /\ [][Next]_vars

NoPublicationBeforeValidation ==
  phase \in {"convert", "decode"} => published = {}
ValidationPrecedence ==
  phase = "done" /\ Failed("conversion") # {} => status = "conversion" /\ published = {}
DecodePreventsPublication ==
  phase = "done" /\ Failed("conversion") = {} /\ Failed("decode") # {} =>
    status = "decode" /\ published = {}
CommitIsAtomic ==
  route = "commit" => IF status = "ok" THEN published = RowNumbers ELSE published = {}
BatchWriteKeepsSuccessfulRows ==
  route = "batchWrite" /\ status = "ok" => published = RowNumbers \ Failed("application")
=============================================================================
