---- MODULE VirtualClockTimers ----
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
  MaxInstant,   \* e.g. 3
  MaxRev,       \* e.g. 4
  MaxTimers     \* e.g. 2

VARIABLES
  now,            \* 0..MaxInstant
  following,      \* BOOLEAN
  peakDrift,      \* 0..MaxInstant (monotonic high-water drift when following)
  backwardsSets,  \* 0..MaxRev
  elapsed,        \* 0..(MaxInstant * MaxRev)
  revision,       \* 0..MaxRev
  prevElapsed,    \* Previous elapsed to verify step monotonicity
  prevRevision,   \* Previous revision to verify step monotonicity
  snapValid,      \* BOOLEAN
  snapInstant,    \* 0..MaxInstant
  snapFollowing,  \* BOOLEAN
  snapGhost,      \* Ghost captured instant
  nextTimerSeq,   \* 1..(MaxTimers + 1)
  timers,         \* SUBSET ((0..MaxInstant) \X (1..MaxTimers))
  firedLog        \* Seq((0..MaxInstant) \X (1..MaxTimers))

vars == <<now, following, peakDrift, backwardsSets, elapsed, revision,
          prevElapsed, prevRevision, snapValid, snapInstant, snapFollowing,
          snapGhost, nextTimerSeq, timers, firedLog>>

TimerDomain == (0..MaxInstant) \X (1..MaxTimers)

TimerLt(a, b) ==
  \/ a[1] < b[1]
  \/ (a[1] = b[1] /\ a[2] < b[2])

TypeOK ==
  /\ now \in 0..MaxInstant
  /\ following \in BOOLEAN
  /\ peakDrift \in 0..MaxInstant
  /\ backwardsSets \in 0..MaxRev
  /\ elapsed \in 0..(MaxInstant * MaxRev)
  /\ revision \in 0..MaxRev
  /\ prevElapsed \in 0..(MaxInstant * MaxRev)
  /\ prevRevision \in 0..MaxRev
  /\ snapValid \in BOOLEAN
  /\ snapInstant \in 0..MaxInstant
  /\ snapFollowing \in BOOLEAN
  /\ snapGhost \in 0..MaxInstant
  /\ nextTimerSeq \in 1..(MaxTimers + 1)
  /\ timers \subseteq TimerDomain

\* INV-TIME-001: `revision` and `elapsed` never decrease, even across backwards sets or snapshot restores
MonotonicRevisionAndElapsed ==
  /\ revision >= prevRevision
  /\ elapsed >= prevElapsed

\* Snapshot immutability across clock mutations & `POST /v1/sessions/{s}/reset`
SnapshotPreservesCapturedInstant ==
  snapValid => (snapInstant = snapGhost)

\* Deterministic `(deadline, seq)` FIFO firing order within a monotonic drain epoch
TimersFireInDeadlineSeqOrder ==
  \A i, j \in 1..Len(firedLog) :
    (i < j) => TimerLt(firedLog[i], firedLog[j])

Init ==
  /\ now = 1
  /\ following = FALSE
  /\ peakDrift = 0
  /\ backwardsSets = 0
  /\ elapsed = 0
  /\ revision = 0
  /\ prevElapsed = 0
  /\ prevRevision = 0
  /\ snapValid = FALSE
  /\ snapInstant = 0
  /\ snapFollowing = FALSE
  /\ snapGhost = 0
  /\ nextTimerSeq = 1
  /\ timers = {}
  /\ firedLog = <<>>

Advance(d) ==
  /\ d \in 0..MaxInstant
  /\ now + d <= MaxInstant
  /\ revision < MaxRev
  /\ prevElapsed' = elapsed
  /\ prevRevision' = revision
  /\ now' = now + d
  /\ elapsed' = elapsed + d
  /\ revision' = revision + 1
  /\ UNCHANGED <<following, peakDrift, backwardsSets, snapValid, snapInstant,
                 snapFollowing, snapGhost, nextTimerSeq, timers, firedLog>>

SetAllowBackwards(target) ==
  /\ target \in 0..MaxInstant
  /\ revision < MaxRev
  /\ prevElapsed' = elapsed
  /\ prevRevision' = revision
  /\ now' = target
  /\ elapsed' = IF target > now THEN elapsed + (target - now) ELSE elapsed
  /\ backwardsSets' = IF target < now THEN backwardsSets + 1 ELSE backwardsSets
  /\ revision' = revision + 1
  /\ firedLog' = IF target < now THEN <<>> ELSE firedLog
  /\ UNCHANGED <<following, peakDrift, snapValid, snapInstant, snapFollowing,
                 snapGhost, nextTimerSeq, timers>>

FreezeOrResume ==
  /\ revision < MaxRev
  /\ prevElapsed' = elapsed
  /\ prevRevision' = revision
  /\ following' = ~following
  /\ peakDrift' = 0
  /\ revision' = revision + 1
  /\ UNCHANGED <<now, backwardsSets, elapsed, snapValid, snapInstant,
                 snapFollowing, snapGhost, nextTimerSeq, timers, firedLog>>

\* Simulates OS wall-clock sampling with backwards jitter while `following = TRUE`:
\* `peakDrift` clamps `now` and `elapsed` forward-only WITHOUT incrementing `revision` (`clock.rs:696`)!
WallSampleWithStepBack(rawDelta) ==
  /\ following = TRUE
  /\ rawDelta \in 0..MaxInstant
  /\ LET effDrift == IF rawDelta > peakDrift THEN rawDelta ELSE peakDrift
         step     == effDrift - peakDrift IN
     /\ now + step <= MaxInstant
     /\ prevElapsed' = elapsed
     /\ prevRevision' = revision
     /\ peakDrift' = effDrift
     /\ now' = now + step
     /\ elapsed' = elapsed + step
     /\ UNCHANGED <<following, backwardsSets, revision, snapValid, snapInstant,
                    snapFollowing, snapGhost, nextTimerSeq, timers, firedLog>>

RegisterTimer(deadline) ==
  /\ nextTimerSeq <= MaxTimers
  /\ deadline \in now..MaxInstant
  /\ prevElapsed' = elapsed
  /\ prevRevision' = revision
  /\ timers' = timers \cup {<<deadline, nextTimerSeq>>}
  /\ nextTimerSeq' = nextTimerSeq + 1
  /\ UNCHANGED <<now, following, peakDrift, backwardsSets, elapsed, revision,
                 snapValid, snapInstant, snapFollowing, snapGhost, firedLog>>

FireNextDueTimer ==
  LET due == {t \in timers : t[1] <= now} IN
  /\ due # {}
  /\ LET best == CHOOSE t \in due : \A other \in due : (t = other \/ TimerLt(t, other)) IN
     /\ prevElapsed' = elapsed
     /\ prevRevision' = revision
     /\ timers' = timers \ {best}
     /\ firedLog' = Append(firedLog, best)
     /\ UNCHANGED <<now, following, peakDrift, backwardsSets, elapsed, revision,
                    snapValid, snapInstant, snapFollowing, snapGhost, nextTimerSeq>>

Checkpoint ==
  /\ prevElapsed' = elapsed
  /\ prevRevision' = revision
  /\ snapValid' = TRUE
  /\ snapInstant' = now
  /\ snapFollowing' = following
  /\ snapGhost' = now
  /\ UNCHANGED <<now, following, peakDrift, backwardsSets, elapsed, revision,
                 nextTimerSeq, timers, firedLog>>

RestoreSnapshot ==
  /\ snapValid = TRUE
  /\ revision < MaxRev
  /\ prevElapsed' = elapsed
  /\ prevRevision' = revision
  /\ now' = snapInstant
  /\ following' = snapFollowing
  /\ peakDrift' = 0
  /\ elapsed' = IF snapInstant > now THEN elapsed + (snapInstant - now) ELSE elapsed
  /\ backwardsSets' = IF snapInstant < now THEN backwardsSets + 1 ELSE backwardsSets
  /\ revision' = revision + 1
  /\ firedLog' = IF snapInstant < now THEN <<>> ELSE firedLog
  /\ UNCHANGED <<snapValid, snapInstant, snapFollowing, snapGhost, nextTimerSeq, timers>>

\* `POST /v1/sessions/{s}/reset` wipes named snapshots while leaving `VirtualClock` untouched (`control.rs:2063-2098`)
SessionDataReset ==
  /\ prevElapsed' = elapsed
  /\ prevRevision' = revision
  /\ snapValid' = FALSE
  /\ UNCHANGED <<now, following, peakDrift, backwardsSets, elapsed, revision,
                 snapInstant, snapFollowing, snapGhost, nextTimerSeq, timers, firedLog>>

Next ==
  \/ \E d \in 0..MaxInstant : Advance(d)
  \/ \E t \in 0..MaxInstant : SetAllowBackwards(t)
  \/ FreezeOrResume
  \/ \E raw \in 0..MaxInstant : WallSampleWithStepBack(raw)
  \/ \E dl \in 0..MaxInstant : RegisterTimer(dl)
  \/ FireNextDueTimer
  \/ Checkpoint
  \/ RestoreSnapshot
  \/ SessionDataReset

Spec == Init /\ [][Next]_vars

====
