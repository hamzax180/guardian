"""The plans. Change names, prices and sizes here; the homepage and the checkout both read this list."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Plan:
    id: str
    name: str
    price: int  # per month, in whole units of the currency
    servers: int
    who: str


# These prices are a first suggestion, not a decision.
PLANS = [
    Plan("solo", "Solo", 19, 1, "For one website or app"),
    Plan("team", "Team", 79, 5, "For a company with a few servers"),
    Plan("agency", "Agency", 299, 25, "For people who look after servers of others"),
]
BY_ID = {plan.id: plan for plan in PLANS}
