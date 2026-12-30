------------------- MODULE PubsubTopicHistory -------------------
EXTENDS Naturals
CONSTANTS KeepDeleted, WrongTarget
VARIABLES history, published, attached, ordinary, topicOnly, ready, expected, matches, now, target
vars == <<history, published, attached, ordinary, topicOnly, ready, expected, matches, now, target>>
Live(ms,t) == {m \in ms : t < m + 3}
Since(ms,t) == {m \in ms : m >= t}
Init == /\ history = {} /\ published = {} /\ attached = FALSE
        /\ ordinary = {} /\ topicOnly = {} /\ ready = {} /\ expected = {}
        /\ matches \in SUBSET (0..2) /\ now = 0 /\ target = 0
Publish == /\ now <= 2 /\ now \notin published
           /\ history' = history \cup {now} /\ published' = published \cup {now}
           /\ ordinary' = IF attached /\ now \in matches THEN ordinary \cup {now} ELSE ordinary
           /\ ready' = ready \cup (ordinary' \ ordinary)
           /\ expected' = expected \cup (ordinary' \ ordinary)
           /\ UNCHANGED <<attached, topicOnly, matches, now, target>>
Subscribe == /\ ~attached /\ attached' = TRUE
             /\ UNCHANGED <<history, published, ordinary, topicOnly, ready, expected, matches, now, target>>
Tick == /\ now < 5 /\ now' = now + 1
        /\ history' = Live(history,now') /\ ready' = Live(ready,now') /\ expected' = Live(expected,now')
        /\ topicOnly' = Live(topicOnly,now')
        /\ UNCHANGED <<published, attached, ordinary, matches, target>>
Recreate == /\ published # {} /\ attached' = FALSE /\ published' = {}
            /\ ordinary' = {} /\ topicOnly' = {} /\ ready' = {} /\ expected' = {}
            /\ history' = IF KeepDeleted THEN history ELSE {}
            /\ UNCHANGED <<now, matches, target>>
Seek == /\ attached /\ target' \in 0..3
        /\ ready' = (IF WrongTarget THEN {m \in history : m > target'}
                      ELSE Since(history,target')) \cap matches
        /\ expected' = Since(Live(published,now),target') \cap matches
        /\ topicOnly' = ready' \ ordinary
        /\ UNCHANGED <<history, published, attached, ordinary, matches, now>>
Next == Publish \/ Subscribe \/ Tick \/ Recreate \/ Seek
Spec == Init /\ [][Next]_vars
NoStaleHistory == history = Live(published,now)
ReplayCorrect == /\ ready = expected
                 /\ ready = ((ready \cap Live(ordinary,now)) \cup topicOnly)
                 /\ topicOnly \cap ordinary = {}
                 /\ topicOnly \subseteq (Since(history,target) \cap matches)
=================================================================
