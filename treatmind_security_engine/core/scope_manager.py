class ScopeManager:
    """Fail-closed scope gate shared by the orchestrator and scanner plugins."""
    def validate(self, target) -> None:
        target.validate()
