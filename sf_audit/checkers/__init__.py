"""Auto-discovery of BaseChecker subclasses.

Drop a new file into this directory that subclasses BaseChecker and sets
``category_key`` + ``category_name`` — it is picked up automatically.
"""

from __future__ import annotations

import importlib
import pkgutil
from dataclasses import dataclass
from pathlib import Path
from typing import Type

from sf_audit.base import BaseChecker


@dataclass
class CheckerMeta:
    """Lightweight descriptor used by the report generator (no instantiation needed)."""
    category_key: str
    category_name: str
    category_emoji: str
    order: int
    cls: Type[BaseChecker]


def discover() -> list[CheckerMeta]:
    """Return CheckerMeta for every BaseChecker subclass found in this package, sorted by order.

    Deduplicates by category_key so re-exported classes (e.g. imports in __init__)
    are never registered twice.
    """
    package_dir = Path(__file__).parent
    metas: list[CheckerMeta] = []
    seen_keys: set[str] = set()

    for _, module_name, _ in pkgutil.iter_modules([str(package_dir)]):
        module = importlib.import_module(f"sf_audit.checkers.{module_name}")
        for attr_name in dir(module):
            obj = getattr(module, attr_name)
            if (
                isinstance(obj, type)
                and issubclass(obj, BaseChecker)
                and obj is not BaseChecker
                and obj.category_key
                and obj.category_key not in seen_keys
            ):
                seen_keys.add(obj.category_key)
                metas.append(
                    CheckerMeta(
                        category_key=obj.category_key,
                        category_name=obj.category_name,
                        category_emoji=obj.category_emoji,
                        order=obj.order,
                        cls=obj,
                    )
                )

    return sorted(metas, key=lambda m: m.order)
