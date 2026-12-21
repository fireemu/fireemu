----------------------- MODULE StorageGcsObjectMetadata -----------------------
EXTENDS Naturals

CONSTANT Mode
VARIABLES phase, stored, answer, expected, generation
vars == <<phase, stored, answer, expected, generation>>

Base == [content |-> "plain", cache |-> "no-cache", custom |-> {"old"}]
ContentEdits == {"omit", "null", "empty", "short", "long"}
CacheEdits == {"omit", "null", "empty", "text"}
CustomEdits == {"omit", "null", "object", "array", "false"}

Patched(obj, content, cache, custom) ==
  [content |-> CASE content = "omit" -> obj.content
                 [] content = "null" -> "default"
                 [] OTHER -> content,
   cache |-> CASE cache = "omit" -> obj.cache
               [] cache = "null" -> "absent"
               [] OTHER -> cache,
   custom |-> CASE custom = "null" -> {}
                [] custom = "object" -> obj.custom \cup {"new"}
                [] OTHER -> obj.custom]

Impl(obj, content, cache, custom) ==
  LET next == Patched(obj, content, cache, custom)
  IN CASE Mode = "drop_empty_content" /\ content = "empty" -> [next EXCEPT !.content = "default"]
       [] Mode = "drop_empty_cache" /\ cache = "empty" -> [next EXCEPT !.cache = "absent"]
       [] Mode = "clear_unsupported" /\ custom \in {"array", "false"} -> [next EXCEPT !.custom = {}]
       [] OTHER -> next

Init ==
  /\ phase = "initial"
  /\ stored = Base
  /\ answer = Base
  /\ expected = Base
  /\ generation = 1

Patch ==
  /\ phase \in {"initial", "firstRead", "secondRead"}
  /\ \E content \in ContentEdits, cache \in CacheEdits, custom \in CustomEdits :
       /\ phase = "firstRead" => <<content, cache, custom>> = <<"omit", "omit", "omit">>
       /\ phase = "secondRead" => <<content, cache, custom>> = <<"null", "null", "null">>
       /\ expected' = Patched(expected, content, cache, custom)
       /\ answer' = Impl(stored, content, cache, custom)
       /\ stored' = answer'
  /\ generation' = generation + 1
  /\ phase' = CASE phase = "initial" -> "firstPatch"
                [] phase = "firstRead" -> "secondPatch"
                [] OTHER -> "thirdPatch"

Read ==
  /\ phase \in {"firstPatch", "secondPatch", "thirdPatch"}
  /\ answer' = stored
  /\ phase' = CASE phase = "firstPatch" -> "firstRead"
                [] phase = "secondPatch" -> "secondRead"
                [] OTHER -> "thirdRead"
  /\ UNCHANGED <<stored, expected, generation>>

Next == Patch \/ Read \/ (phase = "thirdRead" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

MetadataAgrees == answer = expected /\ stored = expected
ReadDoesNotAdvance ==
  /\ phase \in {"firstPatch", "firstRead"} => generation = 2
  /\ phase \in {"secondPatch", "secondRead"} => generation = 3
  /\ phase \in {"thirdPatch", "thirdRead"} => generation = 4

=============================================================================
