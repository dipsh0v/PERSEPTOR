"""HTTP routes, one blueprint per area."""

from . import analysis, lab, library, session, system


def register(app):
    for module in (analysis, library, lab, session, system):
        app.register_blueprint(module.bp)
