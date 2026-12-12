---- MODULE AuthUpdatedSettings ----
EXTENDS Naturals
CONSTANT DropFalse
VARIABLES stage, seed, original, live, disk, other, savedOther
vars == <<stage, seed, original, live, disk, other, savedOther>>
Values == {"absent", "enabled", "disabled"}
Init == /\ stage = "start" /\ seed \in {"absent", "enabled"}
        /\ original \in Values /\ disk = original /\ live = "absent"
        /\ other \in BOOLEAN /\ savedOther = other
Restore == /\ stage = "start" /\ stage' = "restored"
           /\ live' = IF original = "absent" THEN seed ELSE original
           /\ UNCHANGED <<seed, original, disk, other, savedOther>>
Edit == /\ stage \in {"restored", "live"} /\ stage' = "live" /\ live' \in Values /\ other' \in BOOLEAN
        /\ UNCHANGED <<seed, original, disk, savedOther>>
Publish == /\ stage \in {"restored", "live"} /\ stage' = "published"
           /\ disk' = IF DropFalse /\ live = "disabled" THEN "absent" ELSE live
           /\ savedOther' = other
           /\ UNCHANGED <<original, seed, live, other>>
Refuse == /\ stage \in {"restored", "live"} /\ stage' = "refused"
          /\ UNCHANGED <<original, seed, live, other, disk, savedOther>>
Done == /\ stage \in {"published", "refused"} /\ UNCHANGED vars
Next == Restore \/ Edit \/ Publish \/ Refuse \/ Done
Spec == Init /\ [][Next]_vars
Seeded == stage = "restored" => (IF original = "absent" THEN live = seed ELSE live = original)
Preserved == stage # "published" => disk = original
Written == stage = "published" => (disk = live /\ savedOther = other)
====
