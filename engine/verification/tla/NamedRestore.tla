---- MODULE NamedRestore ----
EXTENDS FiniteSets
CONSTANT Leak, SkipAccount, SkipRules, Rotate
VARIABLES registered, open, users, epoch, saved, restored, safe
vars == <<registered, open, users, epoch, saved, restored, safe>>
Users == {"before", "after"}
Empty == [taken |-> FALSE, rules |-> FALSE, accounts |-> {}, serial |-> FALSE]
Init == /\ registered = FALSE /\ open = FALSE /\ users = {}
        /\ epoch = FALSE /\ saved = Empty /\ restored = FALSE /\ safe = TRUE
Transition ==
  /\ registered' = ~registered
  /\ open' = IF Leak THEN open ELSE FALSE
  /\ users' = {} /\ saved' = Empty /\ restored' = FALSE
  /\ epoch' = ~epoch /\ safe' = ~open'
Capture ==
  /\ registered
  /\ saved' = [taken |-> TRUE, rules |-> open, accounts |-> users, serial |-> epoch]
  /\ UNCHANGED <<registered, open, users, epoch, restored, safe>>
Restore ==
  /\ registered /\ saved.taken
  /\ open' = IF SkipRules THEN open ELSE saved.rules
  /\ users' = saved.accounts /\ epoch' = (IF Rotate THEN ~saved.serial ELSE saved.serial) /\ restored' = TRUE
  /\ safe' = (open' = saved.rules)
  /\ UNCHANGED <<registered, saved>>
Next == Transition \/ Capture \/ Restore
        \/ (/\ open' = ~open /\ UNCHANGED <<registered, users, epoch, saved, restored, safe>>)
        \/ (/\ registered /\ users' \in SUBSET Users
            /\ UNCHANGED <<registered, open, epoch, saved, restored, safe>>)
        \/ (/\ registered /\ users' = {} /\ epoch' = ~epoch /\ restored' = FALSE
            /\ UNCHANGED <<registered, open, saved, safe>>)
Admits(u) == epoch = saved.serial /\ (SkipAccount \/ u \in users)
Isolation == safe /\ (restored => (\A u \in Users : Admits(u) <=> u \in users))
====
