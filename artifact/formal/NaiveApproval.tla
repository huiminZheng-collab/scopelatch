--------------------------- MODULE NaiveApproval ---------------------------
EXTENDS FiniteSets, Naturals

CONSTANTS W1, W2
Workers == {W1, W2}

VARIABLES checked, effects, consumed
vars == <<checked, effects, consumed>>

Init ==
    /\ checked = {}
    /\ effects = {}
    /\ consumed = FALSE

Check(w) ==
    /\ w \in Workers
    /\ w \notin checked
    /\ ~consumed
    /\ checked' = checked \cup {w}
    /\ UNCHANGED <<effects, consumed>>

Execute(w) ==
    /\ w \in checked
    /\ w \notin effects
    /\ effects' = effects \cup {w}
    /\ UNCHANGED <<checked, consumed>>

MarkConsumed(w) ==
    /\ w \in effects
    /\ ~consumed
    /\ consumed' = TRUE
    /\ UNCHANGED <<checked, effects>>

Next == \E w \in Workers : Check(w) \/ Execute(w) \/ MarkConsumed(w)

TypeOK ==
    /\ checked \subseteq Workers
    /\ effects \subseteq Workers
    /\ consumed \in BOOLEAN

AtMostOnce == Cardinality(effects) <= 1

Spec == Init /\ [][Next]_vars

=============================================================================
