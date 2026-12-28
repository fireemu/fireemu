---- MODULE FirestoreRestore ----
EXTENDS Naturals
CONSTANTS Monotone, BindBoot
VARIABLES store, saved, generation, wc_version, bootSecret, version, readTime,
          cache, lastSeenVersion, lastSeenReadTime, resume, pending, steps
Clients == {"grpc", "wc"}
server == <<store, saved, generation, wc_version, bootSecret, version, readTime>>
clients == <<cache, lastSeenVersion, lastSeenReadTime, resume>>
vars == <<server, clients, pending, steps>>
Token(c) == <<generation, wc_version, IF BindBoot \/ c = "wc" THEN bootSecret ELSE 0>>
Init == /\ store = 0 /\ saved = 0 /\ generation = 1 /\ wc_version = 1 /\ bootSecret = 1 /\ version = 1 /\ readTime = 1
        /\ cache = [c \in Clients |-> store]
        /\ lastSeenVersion = [c \in Clients |-> version]
        /\ lastSeenReadTime = [c \in Clients |-> readTime]
        /\ resume = [c \in Clients |-> Token(c)]
        /\ pending = {}
        /\ steps = 0
Snapshot == /\ saved' = store
            /\ UNCHANGED <<store, generation, wc_version, bootSecret, version, readTime, pending>>
Write == /\ store' = 1 - store
         /\ wc_version' = wc_version + 1
         /\ version' = readTime + 1
         /\ readTime' = version'
         /\ pending' = Clients
         /\ UNCHANGED <<generation, bootSecret, saved>>
Restore(value) == /\ store' = value
                  /\ generation' = generation + 1
                  /\ wc_version' = wc_version + 1
                  /\ version' = IF Monotone THEN readTime + 1 ELSE 1
                  /\ readTime' = version'
                  /\ pending' = Clients
                  /\ UNCHANGED <<bootSecret, saved>>
Reset == Restore(0)
\* A fresh daemon with a running wall clock and one initial commit.
Restart == /\ store' = 1-store /\ saved' = 0 /\ generation' = 1 /\ wc_version' = 1 /\ bootSecret' = bootSecret+1 /\ version' = readTime+1 /\ readTime' = readTime+1
           /\ pending' = Clients
Change == /\ steps < 4
          /\ steps' = steps + 1
          /\ Snapshot \/ Write \/ Restore(saved) \/ Reset \/ Restart
          /\ UNCHANGED clients
Listen(c) ==
  LET accept == resume[c] # Token(c) /\ version > lastSeenVersion[c] /\ readTime >= lastSeenReadTime[c]
  IN /\ c \in pending
     /\ pending' = pending \ {c}
     /\ IF accept THEN
           /\ cache' = [cache EXCEPT ![c] = store]
           /\ lastSeenVersion' = [lastSeenVersion EXCEPT ![c] = version]
           /\ lastSeenReadTime' = [lastSeenReadTime EXCEPT ![c] = readTime]
           /\ resume' = [resume EXCEPT ![c] = Token(c)]
        ELSE UNCHANGED clients
     /\ UNCHANGED <<server, steps>>
Next == Change \/ (\E c \in Clients : Listen(c)) \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars /\ (\A c \in Clients : WF_vars(Listen(c)))
Converged == \A c \in Clients : cache[c] = store
Drained == pending = {} => Converged
Quiet == <>[](pending = {} /\ Converged)
====
