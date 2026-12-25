---- MODULE WorldObservations ----
EXTENDS Naturals
CONSTANT Bug
VARIABLES failures, checked, epochChanged, correct, hidden, notices, imported
vars == <<failures, checked, epochChanged, correct, hidden, notices, imported>>
Init == /\ epochChanged = FALSE
        /\ failures = 0 /\ checked = 0 /\ correct = TRUE
        /\ hidden = TRUE /\ notices = 0 /\ imported = FALSE
Fail == /\ failures < 2 /\ failures' = failures + 1
        /\ UNCHANGED <<checked, epochChanged, correct, hidden, notices, imported>>
Wait == /\ LET resetDetected == Bug # "daemon" /\ (epochChanged \/ failures < checked)
               baseline == IF Bug = "snapshot" THEN failures ELSE IF resetDetected THEN 0 ELSE checked
               expected == IF epochChanged THEN failures > 0 ELSE failures > checked
           IN correct' = ((failures > baseline) = expected)
        /\ checked' = failures /\ epochChanged' = FALSE
        /\ UNCHANGED <<failures, hidden, notices, imported>>
Reset == /\ failures' = 0 /\ checked' = IF Bug = "reset" THEN checked ELSE 0
         /\ epochChanged' = FALSE
         /\ UNCHANGED <<correct, hidden, notices, imported>>
DaemonReset == /\ failures' = 0 /\ epochChanged' = TRUE
               /\ UNCHANGED <<checked, correct, hidden, notices, imported>>
Read(provider) == /\ LET mask == hidden /\ (provider \/ Bug = "init")
                     IN /\ hidden' = (hidden /\ ~mask)
                        /\ correct' = (mask = (provider /\ hidden))
                  /\ UNCHANGED <<failures, checked, epochChanged, notices, imported>>
Serve(matches) == /\ notices < 2
                  /\ notices' = IF ~matches /\ (notices = 0 \/ Bug = "repeat") THEN notices + 1 ELSE notices
                  /\ UNCHANGED <<failures, checked, epochChanged, correct, hidden, imported>>
Write(seed) == /\ imported' = (imported \/ seed)
               /\ LET emitted == ~seed \/ Bug = "seed"
                  IN correct' = (emitted = ~seed)
               /\ UNCHANGED <<failures, checked, epochChanged, hidden, notices>>
Next == DaemonReset \/ Fail \/ Wait \/ Reset \/ (\E b \in BOOLEAN : Read(b) \/ Serve(b) \/ Write(b))
Spec == Init /\ [][Next]_vars
Observed == correct /\ (epochChanged \/ checked <= failures) /\ notices <= 1
====
