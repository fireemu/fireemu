---- MODULE PubsubRegistryRestore ----
EXTENDS Naturals

CONSTANTS IgnoreIncoming, ReplaceForeign
Missing == "missing"
Original == "original"
Recreated == "recreated"

VARIABLES phase, attachment, ownedTopic, foreignTopic, baseline, foreignBaseline, ownedQueue, foreignQueue, generation
vars == <<phase, attachment, ownedTopic, foreignTopic, baseline, foreignBaseline, ownedQueue, foreignQueue, generation>>

Init ==
  /\ phase = "live"
  /\ attachment \in {"incoming", "outgoing", "none"}
  /\ ownedTopic \in {Missing, Original, Recreated}
  /\ foreignTopic \in {Missing, Original, Recreated}
  /\ baseline = ownedTopic
  /\ foreignBaseline = foreignTopic
  /\ ownedQueue = "later"
  /\ foreignQueue = "retained"
  /\ generation = 0

\* The incoming edge is present only while the foreign subscription is attached to the current owned topic.
IncomingMatches == attachment # "incoming" \/ ownedTopic \in {Missing, Original}
OutgoingMatches == attachment # "outgoing" \/ foreignTopic = Original

Prepare ==
  /\ phase = "live"
  /\ generation < 2
  /\ OutgoingMatches
  /\ IncomingMatches \/ IgnoreIncoming
  /\ phase' = "prepared"
  /\ UNCHANGED <<attachment, ownedTopic, foreignTopic, baseline, foreignBaseline, ownedQueue, foreignQueue, generation>>

Abort ==
  /\ phase = "prepared"
  /\ phase' = "live"
  /\ UNCHANGED <<attachment, ownedTopic, foreignTopic, baseline, foreignBaseline, ownedQueue, foreignQueue, generation>>

Commit ==
  /\ phase = "prepared"
  /\ phase' = "live"
  /\ generation' = generation + 1
  /\ ownedTopic' = Original
  /\ ownedQueue' = "captured"
  /\ foreignQueue' = IF ReplaceForeign THEN "captured" ELSE foreignQueue
  /\ UNCHANGED <<attachment, foreignTopic, baseline, foreignBaseline>>

Idle ==
  /\ phase = "live"
  /\ (generation = 2 \/ ~OutgoingMatches \/ (~IncomingMatches /\ ~IgnoreIncoming))
  /\ UNCHANGED vars
Next == Prepare \/ Abort \/ Commit \/ Idle
Spec == Init /\ [][Next]_vars

PreserveForeign == foreignTopic = foreignBaseline /\ foreignQueue = "retained"
PreserveBeforeCommit == generation = 0 => ownedTopic = baseline /\ ownedQueue = "later"
RestoreOwned == generation > 0 => ownedTopic = Original /\ ownedQueue = "captured"
PreserveAttachments ==
  generation > 0 => /\ (attachment = "incoming" => baseline \in {Missing, Original})
                    /\ OutgoingMatches
====
