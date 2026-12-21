"""Approval-aware simulated response dispatcher."""
from dataclasses import dataclass
from uuid import uuid4


@dataclass
class Action:
    id: str
    kind: str
    target: str
    status: str = "PENDING_APPROVAL"


class SimulatedSOARDispatcher:
    def __init__(self):
        self.actions: dict[str, Action] = {}

    def request(self, kind: str, target: str) -> Action:
        action = Action(str(uuid4()), kind, target)
        self.actions[action.id] = action
        return action

    def approve(self, action_id: str) -> Action:
        action = self.actions[action_id]
        if action.status != "PENDING_APPROVAL":
            raise ValueError("Only pending actions can be approved")
        action.status = "EXECUTED"
        return action

    def rollback(self, action_id: str) -> Action:
        action = self.actions[action_id]
        if action.status != "EXECUTED":
            raise ValueError("Only executed actions can be rolled back")
        action.status = "ROLLED_BACK"
        return action
