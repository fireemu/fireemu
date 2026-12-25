---- MODULE WorldObservations ----
EXTENDS Naturals
CONSTANT Bug
VARIABLES deadLettered, tasksFailed, epoch, checked, correct, hidden, notices, imported
counts == <<deadLettered, tasksFailed, epoch>>
vars == <<counts, checked, correct, hidden, notices, imported>>
Sample(e,d,t) == [generation |-> e, dead |-> d, tasks |-> t]
Init == /\ deadLettered = 0 /\ tasksFailed = 0 /\ epoch = 0 /\ checked = Sample(0,0,0) /\ correct = TRUE
        /\ hidden = TRUE /\ notices = 0 /\ imported = FALSE
Fail == /\ \/ /\ deadLettered < 2 /\ deadLettered' = deadLettered + 1 /\ UNCHANGED tasksFailed
           \/ /\ tasksFailed < 2 /\ tasksFailed' = tasksFailed + 1 /\ UNCHANGED deadLettered
        /\ UNCHANGED <<epoch, checked, correct, hidden, notices, imported>>
Wait == /\ LET changed == epoch > checked.generation
               newer == changed /\ Bug # "daemon"
               baseD == IF newer /\ (Bug = "session" \/ deadLettered < checked.dead) THEN 0 ELSE checked.dead
               baseT == IF newer THEN 0 ELSE checked.tasks
               reported == IF Bug = "snapshot" THEN <<0,0>> ELSE <<deadLettered - baseD, tasksFailed - baseT>>
               expectedD == IF changed /\ deadLettered < checked.dead THEN deadLettered ELSE deadLettered - checked.dead
               expectedT == IF changed THEN tasksFailed ELSE tasksFailed - checked.tasks
           IN correct' = (reported = <<expectedD, expectedT>>)
        /\ checked' = Sample(epoch,deadLettered,tasksFailed)
        /\ UNCHANGED <<counts, hidden, notices, imported>>
Reset == /\ deadLettered' = 0 /\ tasksFailed' = 0 /\ epoch' = 0 /\ checked' = IF Bug = "reset" THEN checked ELSE Sample(0,0,0)
         /\ UNCHANGED <<correct, hidden, notices, imported>>
SessionReset == /\ epoch < 2 /\ epoch' = epoch + 1 /\ tasksFailed' = 0
                /\ UNCHANGED <<deadLettered, checked, correct, hidden, notices, imported>>
SnapshotRestore == /\ epoch < 2 /\ deadLettered' = 0 /\ tasksFailed' = 0 /\ epoch' = epoch + 1
                   /\ UNCHANGED <<checked, correct, hidden, notices, imported>>
Read(provider) == /\ LET mask == hidden /\ (provider \/ Bug = "init")
                     IN /\ hidden' = (hidden /\ ~mask)
                        /\ correct' = (mask = (provider /\ hidden))
                  /\ UNCHANGED <<counts, checked, notices, imported>>
Serve(matches) == /\ notices < 2
                  /\ notices' = IF ~matches /\ (notices = 0 \/ Bug = "repeat") THEN notices + 1 ELSE notices
                  /\ UNCHANGED <<counts, checked, correct, hidden, imported>>
Write(seed) == /\ imported' = (imported \/ seed)
               /\ LET emitted == ~seed \/ Bug = "seed"
                  IN correct' = (emitted = ~seed)
               /\ UNCHANGED <<counts, checked, hidden, notices>>
Next == SessionReset \/ SnapshotRestore \/ Fail \/ Wait \/ Reset \/ (\E b \in BOOLEAN : Read(b) \/ Serve(b) \/ Write(b))
Spec == Init /\ [][Next]_vars
Observed == correct /\ (checked.generation < epoch \/ (checked.dead <= deadLettered /\ checked.tasks <= tasksFailed)) /\ notices <= 1
====
