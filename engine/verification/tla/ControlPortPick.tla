-------------------------- MODULE ControlPortPick ---------------------------
EXTENDS Naturals, FiniteSets
CONSTANT AcceptCollision, DropEarly
VARIABLES avoid, phase, held, rejected, chosen, attempts
vars == <<avoid, phase, held, rejected, chosen, attempts>>
Ports == 1..4
Limit == 3
Init ==
  /\ avoid \in SUBSET Ports
  /\ phase = "picking" /\ attempts = 0 /\ chosen = 0
  /\ held = {} /\ rejected = {}
Offer ==
  /\ phase = "picking"
  /\ \E p \in Ports \ held :
       LET collision == p \in avoid /\ ~AcceptCollision
       IN /\ attempts' = attempts + 1
          /\ held' = IF collision /\ ~DropEarly THEN held \cup {p} ELSE held
          /\ rejected' = IF collision THEN rejected \cup {p} ELSE rejected
          /\ phase' = IF ~collision \/ attempts' = Limit THEN "releasing" ELSE "picking"
          /\ chosen' = IF collision THEN 0 ELSE p
  /\ UNCHANGED avoid
Fail ==
  /\ phase = "picking"
  /\ phase' = "releasing"
  /\ UNCHANGED <<avoid, held, rejected, chosen, attempts>>
Release ==
  /\ phase = "releasing"
  /\ phase' = "done" /\ held' = {}
  /\ UNCHANGED <<avoid, rejected, chosen, attempts>>
Next == Offer \/ Fail \/ Release \/ (phase = "done" /\ UNCHANGED vars)
Fresh == chosen = 0 \/ chosen \notin avoid
Retained == phase # "done" => held = rejected
Cleanup == /\ attempts <= Limit
           /\ phase = "picking" => attempts < Limit
           /\ phase = "done" => held = {}
           /\ Cardinality(rejected) <= attempts
=============================================================================
