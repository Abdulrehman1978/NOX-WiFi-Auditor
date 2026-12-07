"""Module registry: every capability NOX ships, in a stable order."""

from __future__ import annotations

from typing import Dict, List, Optional

from .base import Module, ModuleContext, TargetModule
from .bettercap import BettercapModule
from .crack import CrackModule
from .deauth import DeauthModule
from .enterprise import EnterpriseModule
from .evil_twin import EvilTwinModule
from .handshake import HandshakeModule
from .passive import PassiveModule
from .pmkid import PmkidModule
from .recon import ReconModule
from .responder import ResponderModule
from .wps import WpsPixieModule, WpsScanModule

MODULES: List[Module] = [
    ReconModule(),
    PassiveModule(),
    PmkidModule(),
    HandshakeModule(),
    DeauthModule(),
    WpsScanModule(),
    WpsPixieModule(),
    EvilTwinModule(),
    EnterpriseModule(),
    ResponderModule(),
    CrackModule(),
    BettercapModule(),
]

BY_NAME: Dict[str, Module] = {module.name: module for module in MODULES}


def names() -> List[str]:
    return [module.name for module in MODULES]


def get(name: str) -> Module:
    try:
        return BY_NAME[name]
    except KeyError as error:
        raise KeyError(f"unknown module: {name}") from error


def select(requested: Optional[List[str]] = None) -> List[Module]:
    if not requested:
        return list(MODULES)
    return [get(name) for name in requested]


__all__ = [
    "MODULES",
    "BY_NAME",
    "Module",
    "ModuleContext",
    "TargetModule",
    "get",
    "names",
    "select",
]
