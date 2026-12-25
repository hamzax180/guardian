"""What the hunter searches for when no alarm went off, one after the other."""

HUNTS = {
    "patient": ("Attackers who stay below the limits", "someone who comes back day after day with a few careful attempts, too few to be blocked"),
    "foothold": ("Ways to come back after a restart", "a recently added start-up file, account, SSH key or scheduled job that nobody can explain"),
    "missed": ("Attacks that no rule recognised", "website requests that are attacks although no rule recognised them, above all those that got a 200 or 500 answer"),
    "leaving": ("Programs that talk to strangers", "a program with a connection to an unknown machine, or that runs from an unusual place"),
    "same": ("One attacker behind several addresses", "several addresses that belong to the same attacker, some of them not blocked yet"),
    "doors": ("Doors that should be closed", "services that anyone on the internet can reach although only this server needs them, and protection that is not running"),
}
