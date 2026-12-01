"""PERSEPTOR backend: app setup. Routes live in api/routes/, the analysis in modules/pipeline/."""

import os
import sys

from flask import Flask
from flask_cors import CORS

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.config import config
from modules.logging_config import create_flask_request_logger, get_logger, setup_logging

setup_logging(level=config.logging.level, log_format=config.logging.format, file_path=config.logging.file_path)
logger = get_logger("api")

from modules.database import init_db
from modules.security import apply_security_headers
from modules.sigma_matcher import warm_up as warm_sigma_index

import routes
from routes.common import SIGMA_CORPUS_DIR

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": config.security.cors_origins}}, supports_credentials=True)
create_flask_request_logger(app)


@app.after_request
def add_security_headers(response):
    return apply_security_headers(response)


routes.register(app)

init_db()
logger.info("Database initialized")
warm_sigma_index(SIGMA_CORPUS_DIR)


if __name__ == "__main__":
    logger.info(f"Starting {config.app_name} v{config.version}")
    logger.info(f"Default AI provider: {config.default_provider}, model: {config.default_model}")

    # The Werkzeug debugger runs arbitrary code from the browser, so it is only
    # allowed when the server listens on loopback.
    debug = config.debug
    if debug and config.host not in ("127.0.0.1", "localhost", "::1"):
        logger.warning(f"FLASK_DEBUG ignored: the debugger is never exposed on {config.host}")
        debug = False

    # The reloader stays off: file-watch events during long analyses restart
    # Flask mid-request and drop the frontend's stream.
    app.run(
        host=config.host,
        debug=debug,
        port=config.port,
        use_reloader=False,
    )
