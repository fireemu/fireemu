---- MODULE RtdbRulesDryRun ----
CONSTANT Leak
VARIABLES live, published, notified, publishAllowed
Init == /\ live = FALSE /\ published = FALSE
        /\ notified = FALSE /\ publishAllowed = FALSE
Next == \E dry, valid, recheck, candidate \in BOOLEAN :
          /\ publishAllowed' = (valid /\ ~dry)
          /\ live' = IF valid /\ (~dry \/ Leak) THEN candidate ELSE live
          /\ published' = IF publishAllowed' THEN candidate ELSE published
          /\ notified' = (valid /\ (~dry \/ Leak) /\ recheck)
OnlyPublished == live = published /\ (notified => publishAllowed)
====
