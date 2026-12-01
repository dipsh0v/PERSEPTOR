"""Saved reports and rules."""

import yaml
from flask import Blueprint, Response, jsonify

from modules.database import ReportRepository, RuleRepository
from modules.middleware import rate_limit
from modules.pipeline.analysis import match_with_sigmahq
from modules.security import sanitize_for_json

from .common import SIGMA_CORPUS_DIR, logger

bp = Blueprint("library", __name__)


@bp.route("/api/rules", methods=["GET"])
@rate_limit("read")
def get_rules():
    try:
        rules = RuleRepository.list_all()
        return jsonify({"rules": rules, "count": len(rules)})
    except Exception as e:
        logger.error(f"Error fetching rules: {e}")
        return jsonify({"error": str(e)}), 500


@bp.route("/api/rules/<rule_id>", methods=["DELETE"])
def delete_rule(rule_id):
    try:
        if not RuleRepository.delete(rule_id):
            return jsonify({"error": "Rule not found"}), 404
        return jsonify({"message": "Rule deleted successfully"})
    except Exception as e:
        logger.error(f"Error deleting rule: {e}")
        return jsonify({"error": str(e)}), 500


@bp.route("/api/rules/<rule_id>/download", methods=["GET"])
def download_rule(rule_id):
    """A rule as a YAML file."""
    try:
        rule = RuleRepository.get_by_id(rule_id)
        if not rule:
            return jsonify({"error": "Rule not found"}), 404
        yaml_content = yaml.dump(rule["rule_content"], default_flow_style=False, allow_unicode=True)
        safe_title = rule["title"].replace(" ", "_").replace("/", "_")
        return Response(
            yaml_content,
            mimetype="text/yaml",
            headers={"Content-Disposition": f'attachment; filename="{safe_title}.yaml"'},
        )
    except Exception as e:
        logger.error(f"Error downloading rule: {e}")
        return jsonify({"error": str(e)}), 500


@bp.route("/api/reports", methods=["GET"])
@rate_limit("read")
def get_reports():
    try:
        reports = ReportRepository.list_all()
        return jsonify({"reports": reports, "count": len(reports)})
    except Exception as e:
        logger.error(f"Error fetching reports: {e}")
        return jsonify({"error": str(e)}), 500


@bp.route("/api/reports/<report_id>/sigma-match", methods=["GET"])
@rate_limit("read")
def report_sigma_match(report_id):
    """Compare a stored report with the current SigmaHQ corpus."""
    report = ReportRepository.get_by_id(report_id)
    if not report:
        return jsonify({"error": "Report not found"}), 404
    result = match_with_sigmahq(
        SIGMA_CORPUS_DIR,
        report.get("generated_sigma_rules") or "",
        report.get("analysis_data") or {},
        (report.get("mitre_mapping") or {}).get("techniques") or [],
    )
    return jsonify(sanitize_for_json(result))


@bp.route("/api/reports/<report_id>", methods=["DELETE"])
def delete_report(report_id):
    try:
        if not ReportRepository.delete(report_id):
            return jsonify({"error": "Report not found"}), 404
        logger.info(f"Deleted report with ID: {report_id}")
        return jsonify({"message": "Report deleted successfully"})
    except Exception as e:
        logger.error(f"Error deleting report: {e}")
        return jsonify({"error": str(e)}), 500
