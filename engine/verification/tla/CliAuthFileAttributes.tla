------------------------- MODULE CliAuthFileAttributes -------------------------
EXTENDS Sequences, Naturals
CONSTANT Fault
VARIABLES input, position, phase, staged, published, visible
vars == <<input, position, phase, staged, published, visible>>
Inputs == {"absent", "blank", "empty", "padded", "normal", "invalid", "expands"}
Prior == <<"previous">>
Visible(v) == IF v = "blank" THEN "absent" ELSE v
Export(v) == CASE v = "empty" -> "absent" [] v = "padded" -> "normal" [] v = "expands" -> "oversize" [] OTHER -> v
Expected(v) == CASE v \in {"absent", "blank", "empty"} -> "absent" [] v = "expands" -> "oversize" [] OTHER -> "normal"
Init == /\ input \in [1..2 -> Inputs]
        /\ position = 1 /\ phase = "reading"
        /\ staged = <<>> /\ published = Prior /\ visible = <<>>
Read ==
  /\ phase = "reading" /\ position <= 2
  /\ IF input[position] = "invalid"
     THEN /\ phase' = "refused"
          /\ published' = IF Fault = "partial" THEN staged ELSE published
          /\ UNCHANGED <<position, staged>>
     ELSE /\ position' = position + 1
          /\ staged' = Append(staged, Visible(input[position]))
          /\ UNCHANGED <<phase, published>>
  /\ UNCHANGED <<input, visible>>
Install ==
  /\ phase = "reading" /\ position = 3
  /\ phase' = "installed" /\ visible' = staged
  /\ UNCHANGED <<input, position, staged, published>>
Publish ==
  /\ phase = "installed" /\ phase' = "published"
  /\ published' = IF Fault = "raw" THEN visible ELSE [i \in 1..2 |-> Export(visible[i])]
  /\ UNCHANGED <<input, position, staged, visible>>
Reload ==
  /\ phase = "published"
  /\ IF Fault # "oversize" /\ (\E i \in 1..2 : published[i] = "oversize")
     THEN /\ phase' = "reloadRefused" /\ UNCHANGED visible
     ELSE /\ phase' = "reloaded" /\ visible' = [i \in 1..2 |-> Visible(published[i])]
  /\ UNCHANGED <<input, position, staged, published>>
Done == phase \in {"refused", "reloaded", "reloadRefused"}
Advance == Read \/ Install \/ Publish \/ Reload
Next == Advance \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Advance)
Preserved == phase \in {"reading", "refused", "installed"} => published = Prior
Original == phase = "installed" => visible = [i \in 1..2 |-> Visible(input[i])]
Canonical == phase \in {"published", "reloaded", "reloadRefused"} => published = [i \in 1..2 |-> Expected(input[i])]
RoundTrip == phase = "reloaded" => visible = published
Size == phase \in {"reloaded", "reloadRefused"} =>
          ((phase = "reloadRefused") <=> (\E i \in 1..2 : input[i] = "expands"))
Complete == <>Done
===============================================================================
