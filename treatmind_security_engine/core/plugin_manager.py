from .base_scanner import BaseScanner


class PluginManager:
    def __init__(self): self._plugins: dict[str, type[BaseScanner]] = {}
    def register(self, plugin: type[BaseScanner]) -> None:
        if not issubclass(plugin, BaseScanner): raise TypeError("plugins must extend BaseScanner")
        if plugin.name in self._plugins: raise ValueError(f"plugin already registered: {plugin.name}")
        self._plugins[plugin.name] = plugin
    def compatible(self, target) -> list[BaseScanner]:
        return [scanner for cls in self._plugins.values()
                if target.target_type in cls.supported_target_types
                and (scanner := cls()).is_compatible(target)]
    def compatible_entries(self, target):
        """Return compatible instances while isolating plugin constructor failures."""
        entries = []
        for cls in self._plugins.values():
            if target.target_type not in cls.supported_target_types:
                continue
            try:
                scanner = cls()
                if scanner.is_compatible(target):
                    entries.append((cls.name, scanner, None))
            except Exception as exc:
                entries.append((cls.name, None, exc))
        return entries
    def names(self) -> tuple[str, ...]: return tuple(self._plugins)
    def select(self, names) -> "PluginManager":
        """Return a manager containing only registered plugins named by the caller."""
        requested = tuple(dict.fromkeys(names))
        unknown = sorted(set(requested) - set(self._plugins))
        if unknown:
            raise ValueError(f"unknown scanner plugin(s): {', '.join(unknown)}")
        selected = PluginManager()
        for name in requested:
            selected.register(self._plugins[name])
        return selected
