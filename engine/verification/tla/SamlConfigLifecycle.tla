-------------------------- MODULE SamlConfigLifecycle --------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Scopes, IDs, MaxSequence, PartialCreate

VARIABLES records, seq, failedCreate
vars == <<records, seq, failedCreate>>

NoRecord == [number |-> 0, value |-> 0]
Values == 1..2

Init ==
  /\ records = [s \in Scopes |-> [id \in IDs |-> NoRecord]]
  /\ seq = [s \in Scopes |-> 0]
  /\ failedCreate = [s \in Scopes |-> {}]

TypeOK ==
  /\ records \in [Scopes -> [IDs -> [number : 0..MaxSequence, value : 0..2]]]
  /\ seq \in [Scopes -> 0..MaxSequence]
  /\ failedCreate \in [Scopes -> SUBSET IDs]

CreationOrder ==
  \A s \in Scopes :
    /\ \A id \in IDs :
        /\ (records[s][id].number = 0) = (records[s][id].value = 0)
        /\ records[s][id].number <= seq[s]
    /\ \A i, j \in IDs :
        (i /= j /\ records[s][i].number /= 0) => records[s][i].number /= records[s][j].number

FailedCreateInvisible ==
  \A s \in Scopes : \A id \in failedCreate[s] : records[s][id] = NoRecord

Create(s, id, v) ==
  /\ records[s][id] = NoRecord
  /\ seq[s] < MaxSequence
  /\ records' = [records EXCEPT ![s][id] = [number |-> seq[s] + 1, value |-> v]]
  /\ seq' = [seq EXCEPT ![s] = @ + 1]
  /\ failedCreate' = [failedCreate EXCEPT ![s] = @ \ {id}]

CreateFails(s, id, v) ==
  /\ records[s][id] = NoRecord
  /\ failedCreate' = [failedCreate EXCEPT ![s] = @ \cup {id}]
  /\ records' = IF PartialCreate THEN [records EXCEPT ![s][id].value = v] ELSE records
  /\ UNCHANGED seq

Patch(s, id, v) ==
  /\ records[s][id] /= NoRecord
  /\ records' = [records EXCEPT ![s][id].value = v]
  /\ UNCHANGED <<seq, failedCreate>>

Delete(s, id) ==
  /\ records[s][id] /= NoRecord
  /\ records' = [records EXCEPT ![s][id] = NoRecord]
  /\ UNCHANGED <<seq, failedCreate>>

Next ==
  \/ \E s \in Scopes, id \in IDs, v \in Values :
       Create(s, id, v) \/ CreateFails(s, id, v) \/ Patch(s, id, v)
  \/ \E s \in Scopes, id \in IDs : Delete(s, id)
  \* GET, list, rejected patch/delete and named reset preserve configuration.
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars
==============================================================================
