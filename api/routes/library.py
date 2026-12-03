"""Saved reports and rules."""

import yaml
from fastapi import APIRouter, Depends
from fastapi.responses import Response

from modules.database import ReportRepository, RuleRepository
from modules.indicators import watchlist_csv
from modules.middleware import rate_limit
from modules.pipeline.analysis import match_with_sigmahq
from modules.security import sanitize_for_json

from .common import SIGMA_CORPUS_DIR, fail, logger

router = APIRouter()


@router.get("/api/rules", dependencies=[Depends(rate_limit("read"))])
def get_rules():
    rules = RuleRepository.list_all()
    return {"rules": rules, "count": len(rules)}


@router.delete("/api/rules/{rule_id}")
def delete_rule(rule_id: str):
    if not RuleRepository.delete(rule_id):
        fail(404, "Rule not found")
    return {"message": "Rule deleted successfully"}


@router.get("/api/rules/{rule_id}/download")
def download_rule(rule_id: str):
    """A rule as a YAML file."""
    rule = RuleRepository.get_by_id(rule_id)
    if not rule:
        fail(404, "Rule not found")
    yaml_content = yaml.dump(rule["rule_content"], default_flow_style=False, allow_unicode=True)
    safe_title = "".join(c if c.isalnum() or c in "-_." else "_" for c in rule["title"])
    return Response(
        yaml_content,
        media_type="text/yaml",
        headers={"Content-Disposition": f'attachment; filename="{safe_title}.yaml"'},
    )


@router.get("/api/reports/{report_id}/watchlist.csv")
def report_watchlist(report_id: str):
    """The report's indicators as CSV, for a SIEM lookup or watchlist (indicators are not written as rules)."""
    report = ReportRepository.get_by_id(report_id)
    if not report:
        fail(404, "Report not found")
    graph = report.get("attack_graph") or {}
    if not graph.get("indicators"):
        fail(404, "This report was analyzed before indicator roles existed; analyze it again for a watchlist")
    return Response(
        watchlist_csv(graph["indicators"]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="perseptor-watchlist-{report_id[:8]}.csv"'},
    )


@router.get("/api/reports", dependencies=[Depends(rate_limit("read"))])
def get_reports():
    reports = ReportRepository.list_all()
    return {"reports": reports, "count": len(reports)}


@router.get("/api/reports/{report_id}/sigma-match", dependencies=[Depends(rate_limit("read"))])
def report_sigma_match(report_id: str):
    """Compare a stored report with the current SigmaHQ corpus."""
    report = ReportRepository.get_by_id(report_id)
    if not report:
        fail(404, "Report not found")
    result = match_with_sigmahq(
        SIGMA_CORPUS_DIR,
        report.get("generated_sigma_rules") or "",
        report.get("analysis_data") or {},
        (report.get("mitre_mapping") or {}).get("techniques") or [],
    )
    return sanitize_for_json(result)


@router.delete("/api/reports/{report_id}")
def delete_report(report_id: str):
    if not ReportRepository.delete(report_id):
        fail(404, "Report not found")
    logger.info(f"Deleted report with ID: {report_id}")
    return {"message": "Report deleted successfully"}
