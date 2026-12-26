---- MODULE TopicGeneration ----
EXTENDS Naturals
CONSTANT CheckGeneration
VARIABLES owner, topic, saved, attached, delivered
Init == /\ owner = TRUE /\ topic = 1 /\ saved = 0 /\ attached = TRUE /\ delivered = FALSE
Capture == /\ owner /\ saved' = topic /\ UNCHANGED <<owner, topic, attached, delivered>>
Delete == /\ owner /\ owner' = FALSE /\ topic' = 0 /\ attached' = FALSE /\ UNCHANGED <<saved, delivered>>
Recreate == /\ topic = 0 /\ topic' = 2 /\ UNCHANGED <<owner, saved, attached, delivered>>
Restore == /\ saved # 0 /\ attached' = ((~owner /\ ~CheckGeneration) \/ topic = saved)
           /\ UNCHANGED <<owner, topic, saved, delivered>>
Publish == /\ topic # 0 /\ delivered' = (delivered \/ (attached /\ topic # 1))
           /\ UNCHANGED <<owner, topic, saved, attached>>
Next == Capture \/ Delete \/ Recreate \/ Restore \/ Publish
NoStaleDelivery == ~delivered
====
