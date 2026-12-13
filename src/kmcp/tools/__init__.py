"""Auto-import all tool modules to trigger registration.

The tool registry exposes the full inventory of tool wrappers so agents get
maximum capability. test_comprehensive.py's TOOL_ARGS map must include an
entry for every registered tool.
"""

from kmcp.tools.agent_interface import (
    AssessmentDiffTool,
    AssessmentRunTool,
    AssetGraphTool,
    BatchRunTool,
    CoverageSummaryTool,
    EvidenceGetTool,
    FindingsQueryTool,
    FindingTransitionTool,
    JobControlTool,
    ReportGenerateTool,
    ToolCatalogTool,
)
from kmcp.tools.amass import AmassTool
from kmcp.tools.arjun import ArjunTool
from kmcp.tools.bettercap import BettercapTool
from kmcp.tools.bloodhound import BloodhoundTool
from kmcp.tools.commix import CommixTool
from kmcp.tools.crackmapexec import CrackmapexecTool
from kmcp.tools.dirb import DirbTool
from kmcp.tools.dursgo import DursgoTool
from kmcp.tools.enum4linux import Enum4linuxTool

## Excluded: none — full tool inventory registered
from kmcp.tools.farsight import FarsightTool
from kmcp.tools.ffuf import FfufTool
from kmcp.tools.file_download import FileDownloadTool
from kmcp.tools.file_read import FileReadTool
from kmcp.tools.file_write import FileWriteTool
from kmcp.tools.flowlyt import FlowlytTool
from kmcp.tools.generic_command import GenericCommandTool
from kmcp.tools.gobuster import GobusterTool
from kmcp.tools.hashcat import HashcatTool
from kmcp.tools.help_tool import KmcpHelpTool
from kmcp.tools.httpx import HttpxTool
from kmcp.tools.hydra import HydraTool
from kmcp.tools.john import JohnTool
from kmcp.tools.katana import KatanaTool
from kmcp.tools.masscan import MasscanTool
from kmcp.tools.medusa import MedusaTool
from kmcp.tools.msfconsole import MsfconsoleTool
from kmcp.tools.naabu import NaabuTool
from kmcp.tools.netexec import NetexecTool
from kmcp.tools.nmap import NmapTool
from kmcp.tools.nuclei import NucleiTool
from kmcp.tools.parallel_execute import ParallelExecuteTool, ParallelStatusTool
from kmcp.tools.playbook_ad import PlaybookAdTool
from kmcp.tools.playbook_authoring import (
    PlaybookCreateTool,
    PlaybookPublishTool,
    PlaybookValidateTool,
)
from kmcp.tools.playbook_blackbox import (
    PlaybookCatalogTool,
    PlaybookResultTool,
    PlaybookRunTool,
)
from kmcp.tools.playbook_engine_tool import PlaybookEngineTool
from kmcp.tools.playbook_recon import PlaybookReconTool
from kmcp.tools.playbook_tools import PlaybookListTool, PlaybookStatusTool
from kmcp.tools.playbook_webapp import PlaybookWebappTool
from kmcp.tools.python_command import PythonCommandTool
from kmcp.tools.responder import ResponderTool
from kmcp.tools.searchsploit import SearchsploitTool
from kmcp.tools.spiderfoot import SpiderfootTool
from kmcp.tools.sqlmap import SqlmapTool
from kmcp.tools.subfinder import SubfinderTool
from kmcp.tools.template_tools import TemplateListTool, TemplateRunTool
from kmcp.tools.theharvester import TheharvesterTool
from kmcp.tools.vault_tool import (
    VaultDeleteTool,
    VaultListTool,
    VaultQueryTool,
    VaultReadTool,
    VaultStatsTool,
    VaultWriteTool,
)
from kmcp.tools.wfuzz import WfuzzTool
from kmcp.tools.whatweb import WhatwebTool
from kmcp.tools.wpscan import WpscanTool
from kmcp.tools.zap import ZapTool
from kmcp.tools.zighound import ZighoundTool
from kmcp.tools.zizmor import ZizmorTool

# ── Context budget: tool surface tiers ─────────────────────────────────────
# Every MCP tool definition is sent to the agent on every request. Exposing
# fewer tools is the only way to reduce that fixed cost. `ALL_TOOLS` remains
# the canonical inventory used internally (registry, playbooks, Studio); the
# tiers below only control which tools are advertised over MCP.
CORE_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "kmcp_help",
        "tool_catalog",
        "generic_command",
        "nmap",
        "hydra",
        "parallel_execute",
        "assessment_run",
        "batch_run",
        "findings_query",
        "evidence_get",
        "vault_query",
        "vault_write",
        "report_generate",
        "job_control",
        "playbook_run",
        "playbook_list",
        "playbook_catalog",
        "playbook_result",
        "playbook_recon",
        "playbook_engine",
        "playbook_status",
    }
)

# Authoring/admin + duplicate legacy entry points. Available via REST/CLI and
# in `all`, but not advertised to agents by default.
EXTRA_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "playbook_create",
        "playbook_validate",
        "playbook_publish",
        "playbook_webapp",
        "playbook_ad",
        "template_list",
        "template_run",
        "vault_read",
        "vault_list",
        "vault_delete",
        "vault_stats",
        "finding_transition",
        "assessment_diff",
        "coverage_summary",
        "asset_graph",
        "parallel_status",
    }
)


def select_tools(surface: str) -> list:
    """Return the tool instances exposed for a surface tier.

    ``core`` is a small agent-facing set; ``standard`` is the full inventory
    minus authoring/admin extras; ``all`` is everything. Unknown values fail
    closed to ``core`` so a typo cannot silently widen the context surface.
    """
    surface = (surface or "core").strip().lower()
    if surface == "all":
        return list(ALL_TOOLS)
    if surface == "standard":
        return [t for t in ALL_TOOLS if t.name not in EXTRA_TOOL_NAMES]
    return [t for t in ALL_TOOLS if t.name in CORE_TOOL_NAMES]


# Ordered list of tool instances (full inventory)
ALL_TOOLS = [
    KmcpHelpTool(),
    GenericCommandTool(),
    PythonCommandTool(),
    FileReadTool(),
    FileWriteTool(),
    FileDownloadTool(),
    NmapTool(),
    HttpxTool(),
    NucleiTool(),
    FfufTool(),
    KatanaTool(),
    SubfinderTool(),
    AmassTool(),
    SqlmapTool(),
    CommixTool(),
    WpscanTool(),
    Enum4linuxTool(),
    NetexecTool(),
    CrackmapexecTool(),
    BloodhoundTool(),
    TheharvesterTool(),
    SpiderfootTool(),
    NaabuTool(),
    ArjunTool(),
    WhatwebTool(),
    DursgoTool(),
    FlowlytTool(),
    SearchsploitTool(),
    ZighoundTool(),
    ZizmorTool(),
    FarsightTool(),
    MsfconsoleTool(),
    HydraTool(),
    HashcatTool(),
    GobusterTool(),
    MasscanTool(),
    JohnTool(),
    ZapTool(),
    WfuzzTool(),
    DirbTool(),
    MedusaTool(),
    BettercapTool(),
    ResponderTool(),
    ParallelExecuteTool(),
    ParallelStatusTool(),
    PlaybookReconTool(),
    PlaybookWebappTool(),
    PlaybookAdTool(),
    PlaybookEngineTool(),
    PlaybookListTool(),
    PlaybookStatusTool(),
    VaultWriteTool(),
    VaultReadTool(),
    VaultQueryTool(),
    VaultListTool(),
    VaultDeleteTool(),
    VaultStatsTool(),
    FindingTransitionTool(),
    AssessmentDiffTool(),
    CoverageSummaryTool(),
    AssessmentRunTool(),
    BatchRunTool(),
    JobControlTool(),
    FindingsQueryTool(),
    EvidenceGetTool(),
    AssetGraphTool(),
    ToolCatalogTool(),
    ReportGenerateTool(),
    PlaybookRunTool(),
    PlaybookCatalogTool(),
    PlaybookResultTool(),
    PlaybookCreateTool(),
    PlaybookValidateTool(),
    PlaybookPublishTool(),
    TemplateListTool(),
    TemplateRunTool(),
]
