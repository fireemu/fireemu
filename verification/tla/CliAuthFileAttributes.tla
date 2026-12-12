------------------------- MODULE CliAuthFileAttributes -------------------------
EXTENDS Sequences, Naturals
CONSTANT Fault
VARIABLES input, position, phase, staged, published, visible
vars == <<input, position, phase, staged, published, visible>>
Inputs == {"absent", "blank", "empty", "padded", "normal", "invalid"}
Prior == <<"previous">>
Visible(v) == IF v = "blank" THEN "absent" ELSE v
Export(v) == CASE v = "empty" -> "absent" [] v = "padded" -> "normal" [] OTHER -> v
Expected(v) == CASE v \in {"absent", "blank", "empty"} -> "absent" [] OTHER -> "normal"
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
  /\ phase = "published" /\ phase' = "reloaded"
  /\ visible' = [i \in 1..2 |-> Visible(published[i])]
  /\ UNCHANGED <<input, position, staged, published>>
Done == phase \in {"refused", "reloaded"}
Advance == Read \/ Install \/ Publish \/ Reload
Next == Advance \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Advance)
Preserved == phase \in {"reading", "refused", "installed"} => published = Prior
Original == phase = "installed" => visible = [i \in 1..2 |-> Visible(input[i])]
Canonical == phase \in {"published", "reloaded"} => published = [i \in 1..2 |-> Expected(input[i])]
RoundTrip == phase = "reloaded" => visible = published
Complete == <>Done
===============================================================================
