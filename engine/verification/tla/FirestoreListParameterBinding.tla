-------------------- MODULE FirestoreListParameterBinding --------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANT KeepFirst
Names == {"canonical", "alias", "other"}
Values == {"valid", "invalid", "empty"}
Input == [name : Names, value : Values]

VARIABLES strict, params, canon, alias, cursor, answer
vars == <<strict, params, canon, alias, cursor, answer>>

Init ==
  /\ strict \in BOOLEAN
  /\ params \in [1..3 -> Input]
  /\ canon = "absent"
  /\ alias = "absent"
  /\ cursor = 1
  /\ answer = "pending"

Update(previous, value) == IF KeepFirst /\ previous # "absent" THEN previous ELSE value
Consume ==
  /\ cursor <= Len(params)
  /\ LET item == params[cursor] IN
     /\ canon' = IF item.name = "canonical" THEN Update(canon, item.value) ELSE canon
     /\ alias' = IF strict /\ item.name = "alias" THEN Update(alias, item.value) ELSE alias
  /\ cursor' = cursor + 1
  /\ UNCHANGED <<strict, params, answer>>

Resolve(value) ==
  CASE value = "absent" -> "latest"
    [] value = "valid" -> "use-selector"
    [] OTHER -> "reject"

Bind ==
  /\ cursor > Len(params)
  /\ answer = "pending"
  /\ answer' = Resolve(IF alias = "absent" THEN canon ELSE alias)
  /\ UNCHANGED <<strict, params, canon, alias, cursor>>

LastIndex(name) ==
  CHOOSE i \in {0} \cup DOMAIN params :
    /\ (i = 0 \/ params[i].name = name)
    /\ \A j \in DOMAIN params : params[j].name = name => j <= i

Expected ==
  LET i == LastIndex("canonical")
      j == IF strict THEN LastIndex("alias") ELSE 0
      winner == IF j = 0 THEN i ELSE j
  IN Resolve(IF winner = 0 THEN "absent" ELSE params[winner].value)

LastValueWins == answer = "pending" \/ answer = Expected
Done == answer # "pending" /\ UNCHANGED vars
Next == Consume \/ Bind \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Consume) /\ WF_vars(Bind)
Completes == <>(answer # "pending")
==============================================================================
