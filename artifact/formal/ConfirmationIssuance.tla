------------------------ MODULE ConfirmationIssuance ------------------------
EXTENDS FiniteSets, Naturals

CONSTANTS P1, P2, P3, E1, E2, NoEvent, AllowSilentReissue

Permits == {P1, P2, P3}
Events == {E1, E2}
Phases == {"Pending", "Confirmed", "Terminal"}
Budget == 2

VARIABLES phase, authenticated, confirmedEvent, issued, admitted, effects,
          terminalSeen, restarted, lateTried

vars == <<phase, authenticated, confirmedEvent, issued, admitted, effects,
          terminalSeen, restarted, lateTried>>

Init ==
    /\ phase = "Pending"
    /\ authenticated = {}
    /\ confirmedEvent = NoEvent
    /\ issued = {}
    /\ admitted = {}
    /\ effects = {}
    /\ terminalSeen = FALSE
    /\ restarted = FALSE
    /\ lateTried = FALSE

AuthenticatedConfirm ==
    /\ phase = "Pending"
    /\ phase' = "Confirmed"
    /\ authenticated' = {E1}
    /\ confirmedEvent' = E1
    /\ UNCHANGED <<issued, admitted, effects, terminalSeen, restarted,
                    lateTried>>

Timeout ==
    /\ phase = "Pending"
    /\ phase' = "Terminal"
    /\ terminalSeen' = TRUE
    /\ UNCHANGED <<authenticated, confirmedEvent, issued, admitted, effects,
                    restarted, lateTried>>

Restart ==
    /\ ~restarted
    /\ (AllowSilentReissue => phase = "Terminal")
    /\ restarted' = TRUE
    /\ phase' = IF AllowSilentReissue THEN "Confirmed" ELSE phase
    /\ confirmedEvent' = IF AllowSilentReissue THEN E2 ELSE confirmedEvent
    /\ UNCHANGED <<authenticated, issued, admitted, effects, terminalSeen,
                    lateTried>>

LateAllow ==
    /\ phase = "Terminal"
    /\ ~lateTried
    /\ lateTried' = TRUE
    /\ phase' = IF AllowSilentReissue THEN "Confirmed" ELSE phase
    /\ confirmedEvent' = IF AllowSilentReissue THEN E2 ELSE confirmedEvent
    /\ UNCHANGED <<authenticated, issued, admitted, effects, terminalSeen,
                    restarted>>

Issue(p) ==
    /\ p \in Permits
    /\ phase = "Confirmed"
    /\ confirmedEvent \in authenticated
    /\ p \notin issued
    /\ Cardinality(issued) < Budget
    /\ issued' = issued \cup {p}
    /\ UNCHANGED <<phase, authenticated, confirmedEvent, admitted, effects,
                    terminalSeen, restarted, lateTried>>

Admit(p) ==
    /\ p \in issued
    /\ p \notin admitted
    /\ admitted' = admitted \cup {p}
    /\ UNCHANGED <<phase, authenticated, confirmedEvent, issued, effects,
                    terminalSeen, restarted, lateTried>>

Effect(p) ==
    /\ p \in admitted
    /\ p \notin effects
    /\ effects' = effects \cup {p}
    /\ UNCHANGED <<phase, authenticated, confirmedEvent, issued, admitted,
                    terminalSeen, restarted, lateTried>>

Next ==
    \/ AuthenticatedConfirm
    \/ Timeout
    \/ Restart
    \/ LateAllow
    \/ \E p \in Permits : Issue(p) \/ Admit(p) \/ Effect(p)

TypeOK ==
    /\ AllowSilentReissue \in BOOLEAN
    /\ phase \in Phases
    /\ authenticated \subseteq Events
    /\ confirmedEvent \in Events \cup {NoEvent}
    /\ issued \subseteq Permits
    /\ admitted \subseteq Permits
    /\ effects \subseteq Permits
    /\ terminalSeen \in BOOLEAN
    /\ restarted \in BOOLEAN
    /\ lateTried \in BOOLEAN

BudgetChain ==
    /\ Cardinality(effects) <= Cardinality(admitted)
    /\ Cardinality(admitted) <= Cardinality(issued)
    /\ Cardinality(issued) <= Budget

ConfirmationProvenance ==
    phase = "Confirmed" => confirmedEvent \in authenticated

TerminalNonRevival ==
    terminalSeen => phase = "Terminal"

SetAccounting ==
    /\ effects \subseteq admitted
    /\ admitted \subseteq issued

Spec == Init /\ [][Next]_vars

=============================================================================
