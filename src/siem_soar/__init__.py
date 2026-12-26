"""SIEM+SOAR open source original — núcleo de detecção e resposta.

Agente Programação 2/3: motor de regras estilo Sigma, correlação
temporal, playbooks SOAR em YAML e conectores de entrada/saída.
"""
from .connectors import JsonlConnector, SyslogConnector, default_registry, normalize
from .ingest import (SUPPORTED_FORMATS, Detection, IngestBatch, ParseResult,
                     QuarantineRecord, SchemaRegistry, UniversalConnector,
                     detect_format, normalize_fields, normalize_severity,
                     parse_any, parse_many, parse_timestamp_any)
from .correlation import Correlator, parse_timespan
from .cti import (CtiError, Indicator, IndicatorMatch, IndicatorStore,
                  IngestResult, normalize_value, parse_confidence, refang)
from .engine import Engine
from .models import Alert, Event
from .playbooks import Playbook, PlaybookExecutor, load_playbooks
from .rules import Rule, RuleError, eval_condition, load_rules, match_value
from .tenancy import (ROLES, ROLE_PERMISSIONS, AuditLog, AuthorizationError,
                      BreakGlassGrant, Decision, FederatedClaims,
                      OidcClaimsAdapter, PolicyEngine, Principal,
                      RoleAssignment, SamlClaimsAdapter, Session,
                      SessionManager, Tenant, TenantContext,
                      TenantEnvironment, TenantKeyring, TenantStore,
                      TenantUser, TenancyError, normalize_tenant_id)

__version__ = "0.5.0"
__all__ = [
    "Alert", "Correlator", "CtiError", "Engine", "Event", "Indicator",
    "IndicatorMatch", "IndicatorStore", "IngestResult", "JsonlConnector",
    "Playbook", "PlaybookExecutor", "Rule", "RuleError", "SyslogConnector",
    "default_registry", "eval_condition", "load_playbooks", "load_rules",
    "match_value", "normalize", "normalize_fields", "normalize_severity", "normalize_value",
    "parse_any", "parse_many", "parse_timestamp_any", "detect_format",
    "UniversalConnector", "SchemaRegistry", "ParseResult", "IngestBatch",
    "QuarantineRecord", "Detection", "SUPPORTED_FORMATS", "parse_confidence",
    "parse_timespan", "refang", "ROLES", "ROLE_PERMISSIONS", "AuditLog",
    "AuthorizationError", "BreakGlassGrant", "Decision", "FederatedClaims",
    "OidcClaimsAdapter", "PolicyEngine", "Principal", "RoleAssignment",
    "SamlClaimsAdapter", "Session", "SessionManager", "Tenant",
    "TenantContext", "TenantEnvironment", "TenantKeyring", "TenantStore",
    "TenantUser", "TenancyError", "normalize_tenant_id",
]
