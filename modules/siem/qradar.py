"""
IBM QRadar AQL backend and pipeline for pySigma 1.x.

Ported from pySigma-backend-QRadar-AQL 0.3.2 (https://github.com/IBM/pySigma-backend-QRadar-AQL),
which supports only pySigma < 0.12. Changes in the port: the pySigma 1.x transformation API,
the payload pipeline only (fields QRadar has no property for are searched in the payload), the
log source type comes from the rule's product and service, and no third-party `regex` dependency.

    from sigma.collection import SigmaCollection
    QRadarAQLBackend(qradar_pipeline()).convert(SigmaCollection.from_yaml(rule_yaml))
    # ["SELECT * FROM events WHERE devicetype=12 AND ..."]

Original license:

    MIT License

    Copyright (c) 2023 International Business Machines

    Permission is hereby granted, free of charge, to any person obtaining a copy of this software
    and associated documentation files (the "Software"), to deal in the Software without
    restriction, including without limitation the rights to use, copy, modify, merge, publish,
    distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the
    Software is furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all copies or
    substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING
    BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
    NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
    DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
"""

import copy
import ipaddress
import re
from dataclasses import dataclass
from typing import ClassVar, Dict, Iterable, List, Optional, Pattern, Tuple, Union

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionItem,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.deferred import DeferredQueryExpression
from sigma.conversion.state import ConversionState
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaTransformationError, SigmaValueError
from sigma.modifiers import SigmaContainsModifier
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import DetectionItemFailureTransformation, FieldMappingTransformation, SetStateTransformation
from sigma.processing.transformations.base import DetectionItemTransformation, ValueTransformation
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SigmaType,
    SpecialChars,
)

# ─── Mappings ─────────────────────────────────────────────────────────────

FIELDS = {
    "AccessList": "Rule Name",
    "AccessMask": "Access Mask",
    "Accesses": "Accesses",
    "AppID": "Application",
    "AppId": "Application",
    "AppName": "Application",
    "AttributeLDAPDisplayName": ["Username", "Account Name", "Distinguished Name"],
    "AttributeValue": ["Attribute Old Value", "Attribute New Value"],
    "c-useragent": "User Agent",
    "cs-user-agent": "User Agent",
    "cs-username": "Username",
    "CallTrace": "Call Trace",
    "CallerProcessName": "Process Path",
    "cipher": "Ticket Encryption Type",
    "CommandLine": "Command",
    "cs-method": "Method",
    "DestinationHostname": "Destination Hostname",
    "ErrorCode": "Error Code",
    "ExceptionCode": "Error Code",
    "EventID": "Event ID",
    "FailureCode": "Error Code",
    "FileName": "Filename",
    "Filename": "Filename",
    "GrantedAccess": "Granted Access",
    "Hashes": "CONCAT('MD5=', 'MD5 Hash ', 'SHA1=', 'SHA1 Hash ', 'SHA256=', 'SHA256 Hash ', 'IMPHASH=', 'IMP HASH')",
    "HostApplication": "Process Path",
    "HostName": "Hostname",
    "Initiated": "Initiated",
    "Image": ["Process Path", "Process Name"],
    "ImageName": "Process Name",
    "ImagePath": "Process Path",
    "Imphash": "IMP Hash",
    "IntegrityLevel": "Integrity Level",
    "InterfaceUuid": "Source Interface UUID",
    "LogonType": "Logon Type",
    "Message": "Message",
    "Name": "File Path",
    "ObjectName": "Object Name",
    "ObjectType": "Object Type",
    "OriginalFileName": "Filename",
    "ParentCommandLine": "Parent Command",
    "ParentImage": "Parent Process Path",
    "ParentProcessId": "Parent Process ID",
    "Path": "File Path",
    "path": "File Path",
    "Payload": "UTF8(payload)",
    "payload": "UTF8(payload)",
    "PipeName": "Pipe Name",
    "ProcessId": "Process ID",
    "ProcessName": "Process Name",
    "ProcessPath": "Process Path",
    "SamAccountName": "SAM Account Name",
    "Service": "Service Name",
    "ServiceFileName": "Service Filename",
    "ServiceName": "Service Name",
    "ShareName": "Share Name",
    "Signed": "Signed",
    "Status": "Status",
    "StartAddress": "Start Address",
    "TargetFilename": "Filename",
    "TargetImage": "Target Process Path",
    "TargetObject": ["Process Name", "Target Process Name", "Object Name"],
    "TargetUserName": "Target Username",
    "TaskName": "Task Name",
    "TicketEncryptionType": "Ticket Encryption Type",
    "UserName": "Username",
    "Username": "Username",
    "md5": "MD5 Hash",
    "method": "Method",
    "NewTargetUserName": "Target Username",
    "sha1": "SHA1 Hash",
    "sha256": "SHA256 Hash",
    "SourceFilename": "filename",
    "SourceImage": "Source Process Path",
    "USER": "Username",
    "User": "Username",
    "userAgent": "User Agent",
    "user_agent": "User Agent",
    "eventName": "QIDNAME(qid)",
    "ImageLoaded": "CONCAT('file directory', '/', filename)",
}

HOST_FIELDS = {
    "DestinationIp": "destinationip",
    "DestPort": "destinationport",
    "DestinationPort": "destinationport",
    "destination.port": "destinationport",
    "dst_ip": "destinationip",
    "dst_port": "destinationport",
    "SourcePort": "sourceport",
    "src_ip": "sourceip",
}

UNSTRUCTURED_FIELDS = {
    "c-uri": "URL",
    "c-uri-extension": "URL",
    "c-uri-query": "URL",
    "cs-uri": "URL",
    "cs-uri-query": "URL",
    "cs-uri-stem": "URL",
    "properties.message": "Message",
    "ScriptBlockText": "Message",
    "uri": "URL",
}

UNSTRUCTURED_PART_FIELDS = {f"a{i}": "Command" for i in range(6)}

AQL_FIELDS = {**FIELDS, **HOST_FIELDS, **UNSTRUCTURED_FIELDS, **UNSTRUCTURED_PART_FIELDS}

# QRadar log source type IDs (devicetype) per Sigma product and service.
PRODUCT_DEVICETYPES = {
    "aws": [347, 440, 456, 460, 501, 502, 507, 516, 519],
    "MicrosoftAzure": [413],
    "cisco": [6, 20, 23, 26, 30, 31, 41, 56, 90, 94, 95, 113, 114, 115, 116, 117, 179, 182, 183, 194, 248,
              250, 273, 274, 316, 419, 429, 431, 435, 437, 448, 508],
    "gcp": [442, 449, 455, 461],
    "huawei": [269, 283],
    "juniper": [5, 17, 36, 45, 59, 64, 83, 111, 118, 122, 123, 139, 150, 168, 192, 235, 264, 290, 320, 344],
    "linux": [11],
    "m365": [397],
    "macos": [102],
    "okta": [382],
    "sql": [101],
    "windows": [12],
}

SERVICE_DEVICETYPES = {
    "aaa": [143], "apache": [10], "auditd": [11], "auth": [12], "clamav": [11], "cloudtrail": [347],
    "cron": [11], "exchange": [99], "gcp.audit": [449], "iis": [13], "ldp": [17], "lsa-server": [191],
    "microsoft365portal": [397, 452, 515], "okta": [382], "powershell": [12], "rdp": [11, 12],
    "smbclient-security": [11, 12], "sshd": [11], "sudo": [11], "syslog": [11, 12], "sysmon": [12],
    "taskscheduler": [11, 12], "threat_detection": [424], "windefend": [433], "wmi": [12],
}

FIELD_QUOTE_PATTERN = re.compile(r"^\S+$|.*\([^()]*\).*")  # unquoted: no spaces, or a function call


def _number_as_string(value: str):
    return re.match(r"^[0-9%']*$", value)


def _ip_type(value: str) -> Optional[str]:
    if re.match(r"^[0-9a-zA-Z:]+$", value) and re.search(r"^([0-9A-Fa-f]{0,4}:){0,7}[0-9A-Fa-f]{0,4}$", value):
        return "ipv6"
    if re.match(r"^(?:\d{1,3}\.){0,3}\d{0,3}(?:\/\d{1,2})?$", value):
        return "ipv4"
    return None


def _create_ip(val: str, default: str, count: int, splitter: str):
    if "::" in val:
        val = str(ipaddress.ip_address(val).exploded)
    octets = [default] * count
    given = val.split(splitter)
    for i in range(count):
        if len(given) > i:
            octets[i] = given[i] or default
    return ipaddress.ip_address(splitter.join(octets))


# ─── Pipeline ─────────────────────────────────────────────────────────────


class HostFieldsValueTransformation(ValueTransformation):
    """Host field values with a trailing wildcard become CIDR ranges; only `startswith` is supported."""

    def cidr(self, val: str) -> Optional[str]:
        kind = _ip_type(val)
        if kind == "ipv6":
            count, start, end, splitter = 8, "0000", "ffff", ":"
        elif kind == "ipv4":
            count, start, end, splitter = 4, "0", "255", "."
        else:
            return None
        first, last = _create_ip(val, start, count, splitter), _create_ip(val, end, count, splitter)
        return str(list(ipaddress.summarize_address_range(first, last))[0])

    def apply_value(self, field: str, val: SigmaType) -> Optional[Union[SigmaType, Iterable[SigmaType]]]:
        if field in HOST_FIELDS and isinstance(val, SigmaString) and val.contains_special():
            if val.startswith(SpecialChars.WILDCARD_MULTI):
                operator = "contains" if val.endswith(SpecialChars.WILDCARD_MULTI) else "endswith"
                raise SigmaValueError(f"the host field '{field}' does not support '{operator}'; use 'startswith' or an exact match")
            if val.endswith(SpecialChars.WILDCARD_MULTI):
                val = val[:-1]
            try:
                return SigmaCIDRExpression(self.cidr(str(val)))
            except Exception:
                raise SigmaValueError(f"Value {val} can not be transformed to a valid IPv4 or IPv6 CIDR expression")
        return None


class UnstructuredFieldsTransformation(DetectionItemTransformation):
    """Free-text fields (and fields searched in the payload) match as lowercase `contains`."""

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> Optional[Union[SigmaDetection, SigmaDetectionItem]]:
        field, value = detection_item.field, detection_item.value
        if field in UNSTRUCTURED_FIELDS or field in UNSTRUCTURED_PART_FIELDS or field not in AQL_FIELDS:
            # The original lowered only the first value of a list; every value is lowered here.
            for i, v in enumerate(value if isinstance(value, list) else []):
                if isinstance(v, SigmaNumber):
                    value[i] = SigmaString(str(v))
                elif isinstance(v, SigmaString):
                    if field in UNSTRUCTURED_PART_FIELDS:
                        sep = "" if v.s and v.s[0] == SpecialChars.WILDCARD_MULTI else "%"
                        value[i] = SigmaString(f"{field}{sep}{v}".lower())
                    else:
                        value[i] = SigmaString(str(v).lower())
            return SigmaDetectionItem(field=field, modifiers=detection_item.modifiers + [SigmaContainsModifier], value=value)
        return detection_item


@dataclass
class QRadarFieldMappingTransformation(FieldMappingTransformation):
    """Map a field to one or more QRadar properties. The backend quotes names with spaces."""

    def apply_field_name(self, field: str) -> Union[str, List[str]]:
        mappings = copy.deepcopy(self.mapping.get(field)) or []
        return ([mappings] if isinstance(mappings, str) else mappings) or None


@dataclass
class ValueTypeFailureTransformation(DetectionItemFailureTransformation):
    """Value types the payload search cannot express raise; numbers become `field%value` strings."""

    message: str

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
        field, value = detection_item.field, detection_item.value
        if field in AQL_FIELDS:
            return
        value_type = ""
        if isinstance(value, SigmaCompareExpression):
            value_type = "Numeric comparison operation"
        elif isinstance(value, list):
            for i, val in enumerate(value):
                text = str(val)
                if isinstance(val, SigmaNull) or not val:
                    value_type = "Null value"
                elif isinstance(val, SigmaCompareExpression):
                    value_type = "Numeric comparison operation"
                elif isinstance(val, SigmaNumber) or _number_as_string(text):
                    detection_item.value[i] = SigmaString(f"{field}%{text}" if field else text)
                elif isinstance(val, SigmaBool) or (isinstance(val, SigmaString) and val in ["true", "false"]):
                    value_type = "Boolean value"
                elif isinstance(val, SigmaRegularExpression):
                    value_type = "Regular expression value"
                elif isinstance(val, SigmaCIDRExpression):
                    value_type = "CIDR expression"
        if value_type:
            raise SigmaTransformationError(self.message.format(value_type=value_type, field=field))


class UnsupportedFieldsTransformation(DetectionItemTransformation):
    """Fields QRadar has no property for are searched in the event payload."""

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> Optional[Union[SigmaDetection, SigmaDetectionItem]]:
        field, value = detection_item.field, detection_item.value
        if field and field not in AQL_FIELDS:
            detection_item.field = "payload" if isinstance(value, list) and value and isinstance(value[0], SigmaExpansion) else None
        return detection_item


class SetTableTransformation(SetStateTransformation):
    """`flows` for flow log sources, else `events`."""

    def apply(self, rule: SigmaRule) -> None:
        ls = rule.logsource
        is_flow = ls.product in ("qflow", "ipfix") or ls.service == "netflow" or ls.category == "flow"
        self.val = "flows" if is_flow else "events"
        super().apply(rule)


def qradar_pipeline() -> ProcessingPipeline:
    return ProcessingPipeline(
        name="QRadar AQL payload",
        priority=20,
        items=[
            ProcessingItem(identifier="unsupported_value_types_for_unsupported_fields",
                           transformation=ValueTypeFailureTransformation(
                               message="{value_type} is not supported for the field '{field}', which QRadar has no property for")),
            ProcessingItem(identifier="using_payload_for_unsupported_fields", transformation=UnsupportedFieldsTransformation()),
            ProcessingItem(identifier="host_fields_value", transformation=HostFieldsValueTransformation()),
            ProcessingItem(identifier="unstructured_fields", transformation=UnstructuredFieldsTransformation()),
            ProcessingItem(identifier="aql_field_mapping", transformation=QRadarFieldMappingTransformation(mapping=AQL_FIELDS)),
            ProcessingItem(identifier="qradar_table", transformation=SetTableTransformation("table", None)),
        ],
    )


# ─── Backend ──────────────────────────────────────────────────────────────


def _has_top_level_or(query: str, token: str) -> bool:
    depth, start = 0, 0
    parts = []
    for i, ch in enumerate(query):
        if ch == "(":
            if depth == 0:
                parts.append(query[start:i])
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                start = i + 1
    parts.append(query[start:])
    return any(f" {token} " in p for p in parts)


class QRadarAQLBackend(TextQueryBackend):
    name: ClassVar[str] = "QRadar AQL"
    formats: ClassVar[Dict[str, str]] = {"default": "Plain QRadar AQL queries"}
    requires_pipeline: ClassVar[bool] = True

    precedence: ClassVar[Tuple[ConditionItem, ConditionItem, ConditionItem]] = (ConditionNOT, ConditionAND, ConditionOR)
    parenthesize: bool = True
    group_expression: ClassVar[str] = "({expr})"
    token_separator: str = " "
    or_token: ClassVar[str] = "OR"
    and_token: ClassVar[str] = "AND"
    not_token: ClassVar[str] = "NOT"
    eq_token: ClassVar[str] = "="

    field_quote: ClassVar[str] = '"'
    field_quote_pattern: ClassVar[Pattern] = FIELD_QUOTE_PATTERN
    field_quote_pattern_negation: ClassVar[bool] = True

    str_quote: ClassVar[str] = "'"
    escape_char: ClassVar[str] = "'"
    filter_chars: ClassVar[str] = ""
    wildcard_multi: ClassVar[str] = "%"
    wildcard_single: ClassVar[str] = "_"
    add_escaped: ClassVar[str] = "'"
    bool_values: ClassVar[Dict[bool, str]] = {True: "true", False: "false"}

    wildcard_match_str_expression: ClassVar[str] = "LOWER({field}) LIKE {value}"
    wildcard_match_num_expression: ClassVar[str] = "{field} LIKE {value}"

    re_expression: ClassVar[str] = "{field} MATCHES '{regex}'"
    re_escape_char: ClassVar[str] = "'"
    re_escape: ClassVar[Tuple[str]] = ("'",)
    re_escape_escape_char: ClassVar[bool] = True

    cidr_expression: ClassVar[str] = "INCIDR('{value}', {field})"
    field_null_expression: ClassVar[str] = "{field} IS NULL"

    compare_op_expression: ClassVar[str] = "{field} {operator} {value}"
    compare_operators: ClassVar[Dict[SigmaCompareExpression.CompareOperators, str]] = {
        SigmaCompareExpression.CompareOperators.LT: "<",
        SigmaCompareExpression.CompareOperators.LTE: "<=",
        SigmaCompareExpression.CompareOperators.GT: ">",
        SigmaCompareExpression.CompareOperators.GTE: ">=",
    }

    convert_or_as_in: ClassVar[bool] = True
    convert_and_as_in: ClassVar[bool] = False
    in_expressions_allow_wildcards: ClassVar[bool] = False
    field_in_list_expression: ClassVar[str] = "{field} {op}({list})"
    or_in_operator: ClassVar[str] = "IN"
    list_separator: ClassVar[str] = ", "

    unbound_value_str_expression: ClassVar[str] = "LOWER(UTF8(payload)) LIKE {value}"
    unbound_value_num_expression: ClassVar[str] = "UTF8(payload) LIKE {value}"
    unbound_value_re_expression: ClassVar[str] = "UTF8(payload) MATCHES {value}"
    flows_unbound: ClassVar[Dict[str, str]] = {
        "str": "LOWER(UTF8(sourcepayload)) LIKE {value} OR LOWER(UTF8(destinationpayload)) LIKE {value}",
        "num": "UTF8(sourcepayload) LIKE {value} OR UTF8(destinationpayload) LIKE {value}",
        "re": "UTF8(sourcepayload) MATCHES {value} OR UTF8(destinationpayload) MATCHES {value}",
    }

    deferred_start: ClassVar[str] = ""
    deferred_separator: ClassVar[str] = ""
    deferred_only_query: ClassVar[str] = ""

    def _unbound(self, kind: str, state: ConversionState) -> str:
        if state.processing_state.get("table", "events") == "flows":
            return self.flows_unbound[kind]
        return {"str": self.unbound_value_str_expression, "num": self.unbound_value_num_expression,
                "re": self.unbound_value_re_expression}[kind]

    def convert_value_str(self, s: SigmaString, state: ConversionState) -> str:
        """Escape only the characters in add_escaped; wildcards become LIKE wildcards."""
        converted = ""
        for c in s:
            if isinstance(c, str):
                if c in self.filter_chars:
                    continue
                if c in self.add_escaped:
                    converted += self.escape_char
                converted += c
            elif c == SpecialChars.WILDCARD_MULTI:
                converted += self.wildcard_multi
            elif c == SpecialChars.WILDCARD_SINGLE:
                converted += self.wildcard_single
        return self.quote_string(converted) if self.decide_string_quoting(s) else converted

    def convert_condition_not(self, cond: ConditionNOT, state: ConversionState) -> Union[str, DeferredQueryExpression]:
        arg = cond.args[0]
        try:
            if arg.__class__ in self.precedence:
                return f"{self.not_token}({self.convert_condition_group(arg, state)})"
            expr = self.convert_condition(arg, state)
            if isinstance(expr, DeferredQueryExpression):
                return expr.negate()
            return f"{self.not_token}({expr})"
        except TypeError:  # pragma: no cover
            raise SigmaFeatureNotSupportedByBackendError("Operator 'not' not supported by the backend")

    def convert_condition_as_in_expression(self, cond: Union[ConditionOR, ConditionAND], state: ConversionState) -> Union[str, DeferredQueryExpression]:
        return self.field_in_list_expression.format(
            field=self.escape_and_quote_field(cond.args[0].field),
            op=self.or_in_operator if isinstance(cond, ConditionOR) else self.and_in_operator,
            list=self.list_separator.join(
                self.convert_value_str(arg.value, state) if isinstance(arg.value, SigmaString) else f"'{arg.value}'"
                for arg in cond.args
            ),
        )

    def convert_condition_val_str(self, cond: ConditionValueExpression, state: ConversionState) -> Union[str, DeferredQueryExpression]:
        value = self.convert_value_str(cond.value, state)
        if _number_as_string(value):
            return self._unbound("num", state).format(value=value)
        return self._unbound("str", state).format(value=value.lower())

    def convert_condition_val_num(self, cond: ConditionValueExpression, state: ConversionState) -> Union[str, DeferredQueryExpression]:
        return self._unbound("num", state).format(value=cond.value)

    def convert_condition_val_re(self, cond: ConditionValueExpression, state: ConversionState) -> Union[str, DeferredQueryExpression]:
        return self._unbound("re", state).format(value=f"'{self.convert_value_re(cond.value, state)}'")

    def convert_condition_field_eq_val_str(self, cond: ConditionFieldEqualsValueExpression, state: ConversionState) -> Union[str, DeferredQueryExpression]:
        if cond.value.contains_special():
            value = self.convert_value_str(cond.value, state)
            expr = self.wildcard_match_num_expression if _number_as_string(value) else self.wildcard_match_str_expression
            return expr.format(field=self.escape_and_quote_field(cond.field), value=value if _number_as_string(value) else value.lower())
        return super().convert_condition_field_eq_val_str(cond, state)

    def finalize_query_default(self, rule: SigmaRule, query: str, index: int, state: ConversionState) -> str:
        table = state.processing_state.get("table", "events") or "events"
        fields = "*" if not rule.fields else f"*, {', '.join(rule.fields)}"
        types = sorted({d for d in PRODUCT_DEVICETYPES.get(rule.logsource.product, []) + SERVICE_DEVICETYPES.get(rule.logsource.service, [])})
        if not types:
            return f"SELECT {fields} FROM {table} WHERE {query}"
        device = f"devicetype={types[0]}" if len(types) == 1 else f"devicetype IN({', '.join(map(str, types))})"
        if _has_top_level_or(query, self.or_token):
            query = f"({query})"
        return f"SELECT {fields} FROM {table} WHERE {device} {self.and_token} {query}"
