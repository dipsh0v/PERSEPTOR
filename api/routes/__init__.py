"""HTTP routes, one router per area."""

from . import analysis, lab, library, session, system


def register(app):
    for module in (analysis, library, lab, session, system):
        app.include_router(module.router)
