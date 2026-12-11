------------------------------ MODULE RtdbSsePatch ------------------------------
EXTENDS Naturals, Sequences

CONSTANT Fault
VARIABLES phase, id, trial, committed, events

vars == <<phase, id, trial, committed, events>>
Placements == {"outside", "child", "cover"}
Entry == [placement : Placements, changed : BOOLEAN]
Entries == [1..2 -> Entry]
Plans == [rules : BOOLEAN, allowed : BOOLEAN, fits : BOOLEAN, allocated : BOOLEAN, viewChanged : BOOLEAN, entries : Entries]
EmptyPlan == [rules |-> FALSE, allowed |-> FALSE, fits |-> FALSE, allocated |-> FALSE, viewChanged |-> FALSE,
              entries |-> <<[placement |-> "outside", changed |-> FALSE], [placement |-> "outside", changed |-> FALSE]>>]
MaxBatches == 1
Elements(seq) == {seq[i] : i \in DOMAIN seq}
CanCommit(plan) == plan.allowed /\ plan.allocated /\ (~plan.rules \/ plan.fits)
Children(plan) == {i \in 1..2 : plan.entries[i].changed /\ plan.entries[i].placement = "child"}
Covered(plan) == \E i \in 1..2 : plan.entries[i].changed /\ plan.entries[i].placement = "cover"
Frame(batch, plan) ==
  IF Covered(plan)
  THEN IF plan.viewChanged THEN <<[batch |-> batch, kind |-> "put", entries |-> {}]>> ELSE <<>>
  ELSE IF Children(plan) # {} THEN <<[batch |-> batch, kind |-> "patch", entries |-> Children(plan)]>> ELSE <<>>

Init ==
  /\ phase = "idle"
  /\ id = 0
  /\ trial = EmptyPlan
  /\ committed = <<>>
  /\ events = <<>>

Prepare(plan) ==
  /\ phase = "idle"
  /\ id < MaxBatches
  /\ phase' = "trial"
  /\ id' = id + 1
  /\ trial' = plan
  /\ UNCHANGED <<committed, events>>

FinishTrial ==
  LET ok == CanCommit(trial) \/ (Fault = "earlyTrial" /\ trial.rules /\ trial.allowed /\ trial.allocated)
  IN /\ phase = "trial"
     /\ phase' = IF ok THEN "commit" ELSE "idle"
     /\ committed' = IF ok THEN Append(committed, [batch |-> id, plan |-> trial]) ELSE committed
     /\ UNCHANGED <<id, trial, events>>

Send ==
  LET frame == Frame(id, trial)
      subset == <<[batch |-> id, kind |-> "patch", entries |-> {1}]>>
  IN /\ phase = "commit"
     /\ phase' = "sent"
     /\ events' =
       CASE Fault = "partial" /\ ~Covered(trial) /\ Children(trial) = {1, 2} -> events \o subset
         [] Fault = "duplicate" -> events \o frame \o frame
         [] Fault = "missingAfterCommit" /\ ~trial.fits -> events
         [] OTHER -> events \o frame
     /\ UNCHANGED <<id, trial, committed>>

Reply ==
  /\ phase = "sent"
  /\ phase' = "idle"
  /\ UNCHANGED <<id, trial, committed, events>>

Next ==
  \/ \E plan \in Plans : Prepare(plan)
  \/ FinishTrial
  \/ Send
  \/ Reply
  \/ /\ phase = "idle"
     /\ id = MaxBatches
     /\ UNCHANGED vars

NoUnauthorizedCommit == \A commit \in Elements(committed) : CanCommit(commit.plan)
ExactProjection == \A event \in Elements(events) :
                    \E commit \in Elements(committed) : event \in Elements(Frame(commit.batch, commit.plan))
OnlyOnce == \A i, j \in DOMAIN events : i # j => events[i].batch # events[j].batch
SentBeforeReply == phase \in {"sent", "idle"} =>
                    \A commit \in Elements(committed) : Elements(Frame(commit.batch, commit.plan)) \subseteq Elements(events)
=============================================================================
