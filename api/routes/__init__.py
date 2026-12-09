"""HTTP routes, one router per area."""

from . import agent, analysis, lab, library, session, system


def register(app):
    for module in (analysis, library, lab, agent, session, system):
        app.include_router(module.router)
